"""Regresiones de cobertura, contrato CLI e independencia de datos."""
import csv
import hashlib
import json
import runpy
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import numpy as np
import nbformat
from click.testing import CliRunner

from vulnminer.cli import main
from vulnminer.data_quality import canonical_code, validate_partitions
from vulnminer.scanner import collect_target_files, discover_microservices, extract_code_chunks, scan_project

ROOT = Path(__file__).resolve().parents[1]


class ScannerRegressionTests(unittest.TestCase):
    def test_prefix_short_blocks_and_correct_line_numbers(self):
        text = '\nJWT_SECRET = "qa-secret-value"\n' + '\n'.join('# filler' for _ in range(20)) + '\n\ndef ok():\n    pass\n'
        chunks = extract_code_chunks(text, "python")
        self.assertTrue(any("JWT_SECRET" in block for _, block in chunks))
        self.assertTrue(any("pass" in block for _, block in chunks))
        for start, block in chunks:
            self.assertEqual(text.splitlines()[start - 1:start - 1 + len(block.splitlines())], block.splitlines())

    def test_try_stays_in_function_and_arrow_functions_are_separate(self):
        text = 'def load():\n    try:\n        return service.load()\n    except Exception:\n        pass\n'
        self.assertEqual(len(extract_code_chunks(text, "python")), 1)
        js = 'this.first = (req, res) => {\n  res.send("one");\n};\nthis.second = (req, res) => {\n  res.send("two");\n};'
        self.assertEqual(len(extract_code_chunks(js, "javascript")), 2)

    def test_configuration_leading_blanks(self):
        self.assertEqual(extract_code_chunks('\n\nDEBUG=true\n', "config"), [(3, 'DEBUG=true')])

    def test_yaml_and_openapi_are_collected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ['deployment.yaml', 'openapi.json', 'settings.properties']:
                (root / name).write_text('debug=true', encoding='utf-8')
            files = collect_target_files(root, discover_microservices(root))
            self.assertEqual(len(files), 3)
            self.assertTrue(all(lang == 'config' for _, _, lang in files))

    def test_confidence_applies_to_fallback_and_categorized_findings(self):
        # Modelo positivo pero confianza 0.70: no debe eludir --min-confidence=0.95.
        for labels_on in (0, 1):
            with self.subTest(labels_on=labels_on), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / 'application.yml').write_text('debug: true\n' * 12, encoding='utf-8')
                (root / 'unused.pkl.gz').write_bytes(b'fixture de modelo; carga sustituida en esta prueba')
                fake = {'pipeline': SimpleNamespace(transform=lambda codes, langs: np.zeros((len(codes), 1))),
                        'model': SimpleNamespace(predict=lambda x: (np.ones(len(x)), np.full((len(x), 1), labels_on),
                                                                     np.full(len(x), .70), np.full((len(x), 1), .70))),
                        'evaluated_labels': ['A02:2025'], 'model_name': 'fixture', 'version': 'test'}
                with patch('vulnminer.scanner.load_model_bundle', return_value=fake):
                    result = scan_project(root, root / 'unused.pkl.gz', ['owasp2025'], .95)
                    self.assertEqual(result['findings'], [])
                    visible = scan_project(root, root / 'unused.pkl.gz', ['owasp2025'], .45)
                    self.assertEqual(len(visible['findings']), 1)
                    self.assertEqual(len(visible['findings'][0]['technical_evidence']['snippet'].splitlines()), 12)


class CLIRegressionTests(unittest.TestCase):
    def test_invalid_options_fail_before_scan(self):
        runner = CliRunner()
        for options in [['--format', 'invalid'], ['--standards', 'invalid'], ['--format', ''],
                        ['--standards', ''], ['--min-confidence', '1.1'], ['--min-confidence', '-0.1'],
                        ['--min-confidence', 'nan']]:
            with self.subTest(options=options), patch('vulnminer.cli.scan_project') as scanner:
                result = runner.invoke(main, ['scan', str(ROOT / 'demo-microservicios'), *options])
                self.assertNotEqual(result.exit_code, 0)
                scanner.assert_not_called()

    def test_real_model_reports_from_project_root(self):
        with tempfile.TemporaryDirectory() as directory:
            result = CliRunner().invoke(main, ['scan', str(ROOT / 'demo-microservicios'), '--output', directory])
            self.assertEqual(result.exit_code, 0, result.output + repr(result.exception))
            report = json.loads((Path(directory) / 'analisis.json').read_text(encoding='utf-8'))
            self.assertEqual(report['root_path'], '.')
            self.assertGreater(report['summary']['files_analyzed'], 0)
            self.assertGreater(report['summary']['potential_findings'], 0)
            for finding in report['findings']:
                for field in ['technical_evidence', 'line', 'end_line', 'remediation', 'full_rel_path']:
                    self.assertIn(field, finding)
                source = ROOT / 'demo-microservicios' / finding['full_rel_path']
                source_lines = source.read_text(encoding='utf-8').splitlines()
                snippet_lines = finding['technical_evidence']['snippet'].splitlines()
                self.assertEqual(source_lines[finding['line']-1:finding['end_line']], snippet_lines)
            self.assertIn('&lt;', (Path(directory) / 'analisis.html').read_text(encoding='utf-8'))


class DataQualityTests(unittest.TestCase):
    def test_unsafe_yaml_is_in_dataset_with_correct_reference_label(self):
        module = runpy.run_path(str(ROOT / 'scripts/01_generate_dataset.py'))
        code, labels, cwe, _ = module['gen_supply_chain_vuln']('python')
        self.assertIn('yaml.UnsafeLoader', code)
        self.assertEqual(labels, ['A08:2025'])
        self.assertEqual(cwe, 'CWE-502')
        all_rows = module['build_dataset']()
        corrected = next(row for row in all_rows if row['id'] == 'REC-0592')
        self.assertEqual(corrected['labels'], 'A08:2025')
        self.assertEqual(corrected['cwe_id'], 'CWE-502')
        self.assertEqual(corrected['is_vulnerable'], 1)
        with (ROOT / 'data/processed/test.csv').open(encoding='utf-8', newline='') as stream:
            test_rows = list(csv.DictReader(stream))
        delivered = next(row for row in test_rows if row['id'] == corrected['id'])
        self.assertEqual(delivered['labels'], 'A08:2025')
        self.assertEqual(delivered['cwe_id'], 'CWE-502')
        assessment = json.loads((ROOT / 'data/processed/assessment_results.json').read_text(encoding='utf-8'))
        reference = next(row for row in assessment['non_evaluated_reference_cases'] if row['id'] == corrected['id'])
        self.assertEqual(reference['non_evaluated_labels'], ['A08:2025'])
        self.assertEqual(reference['binary_true'], 1)

    def test_generator_reproduces_delivered_rows_and_enforces_separation(self):
        module = runpy.run_path(str(ROOT / 'scripts/01_generate_dataset.py'))
        generated = module['build_dataset']()
        with (ROOT / 'data/raw/dataset_vulnerabilidades.csv').open(encoding='utf-8', newline='') as stream:
            delivered = list(csv.DictReader(stream))
        self.assertEqual([{k: str(v) for k, v in row.items()} for row in generated], delivered)
        validate_partitions(delivered)
        corrupted = [dict(row) for row in delivered]
        corrupted[1]['template_family'] = corrupted[0]['template_family']
        corrupted[1]['split'] = 'test' if corrupted[0]['split'] != 'test' else 'train'
        with self.assertRaises(ValueError):
            validate_partitions(corrupted)

    def test_normalization_detects_comment_only_variation(self):
        self.assertEqual(canonical_code('# hint\ndef f():\n return 1'), canonical_code('// note\ndef f():\n    return 1'))

    def test_model_and_dataset_have_matching_provenance(self):
        manifest = json.loads((ROOT / 'data/processed/dataset_manifest.json').read_text(encoding='utf-8'))
        metadata = json.loads((ROOT / 'models/model_metadata.json').read_text(encoding='utf-8'))
        digest = hashlib.sha256((ROOT / 'data/raw/dataset_vulnerabilidades.csv').read_bytes()).hexdigest()
        self.assertEqual(manifest['dataset_sha256'], digest)
        self.assertEqual(metadata['dataset_sha256'], digest)

    def test_external_snapshots_and_evaluation_match_frozen_references(self):
        base = ROOT / 'evaluation/external'
        sources = json.loads((base / 'sources.json').read_text(encoding='utf-8'))
        assessment = json.loads((ROOT / 'data/processed/external_assessment.json').read_text(encoding='utf-8'))
        self.assertEqual(assessment['reference_sha256'], hashlib.sha256((base / 'cases.json').read_bytes()).hexdigest())
        self.assertEqual(assessment['model_sha256'], hashlib.sha256((ROOT / 'models/vulnminer_model.pkl.gz').read_bytes()).hexdigest())
        for project, source in sources.items():
            self.assertEqual(len(source['commit']), 40)
            for entry in source['files']:
                self.assertEqual(entry['sha256'], hashlib.sha256((base / project / entry['path']).read_bytes()).hexdigest())

    def test_five_notebooks_have_real_execution_without_errors(self):
        paths = sorted((ROOT / 'notebooks').glob('*.ipynb'))
        self.assertEqual(len(paths), 5)
        for path in paths:
            nb = nbformat.read(path, as_version=4)
            nbformat.validate(nb)
            code_cells = [cell for cell in nb.cells if cell.cell_type == 'code']
            self.assertTrue(all(cell.execution_count is not None for cell in code_cells), path.name)
            self.assertTrue(any("phase('" in cell.source for cell in code_cells), path.name)
            self.assertFalse(any(output.output_type == 'error' for cell in code_cells for output in cell.outputs), path.name)


if __name__ == '__main__':
    unittest.main()
