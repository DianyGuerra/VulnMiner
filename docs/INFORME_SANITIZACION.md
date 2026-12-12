# Informe de sanitización de VulnMiner ESPE

**Fecha de revisión** · 12 de diciembre de 2026

**Alcance** · Copia local y dos commits alcanzables desde `master` en [DianyGuerra/VulnMiner](https://github.com/DianyGuerra/VulnMiner).

## Resumen ejecutivo

Se revisaron los 107 archivos versionados, ambos árboles históricos, los mensajes y metadatos de autor y los artefactos distribuidos. La revisión incluyó los textos y metadatos de los PDF, las imágenes PNG, las salidas e imágenes embebidas de los notebooks, los miembros del ZIP de Overleaf y las cadenas del modelo serializado. Para inspeccionar el historial se usó Git en modo de lectura. El repositorio público tenía una sola rama, sin etiquetas, y su punta coincidía con `f4b5e51` al verificarla.

La limpieza sustituyó ocho rutas absolutas en las evidencias actuales por rutas portables. El README se reestructuró en inglés para el portafolio y reconoce al equipo y la contribución de Diana. Los cambios respetan el corpus, el modelo entrenado, las cifras publicadas y las atribuciones académicas. La auditoría se realizó en la copia de trabajo y su publicación en GitHub se autorizó por separado.

## Hallazgos

| Criticidad | Hallazgo y evidencia | Estado |
| --- | --- | --- |
| Media | Seis reportes JSON en `reportes*/` y los notebooks Sample y Model incluían rutas absolutas con nombres de usuario y directorios locales en `f4b5e51`. | Los archivos actuales ya contienen rutas relativas. Las rutas anteriores permanecen en el historial público. |
| Media | El commit inicial `246f9ab` contiene una dirección personal en sus metadatos de autor o confirmación. Una dirección de Git identifica a una persona y no funciona como credencial. | Historial preservado. Confirmar con su titular si desea conservar esa dirección pública. |
| Media | El informe `reportes-docente/analisis.json` y su HTML incluyen fragmentos del proyecto externo `productos-categorias-espam`. La copia local de ese proyecto carece de un archivo de licencia identificable. Tampoco consta autorización de uso público para los logos institucionales de los PDF y el ZIP, ni una autorización explícita de los cuatro autores para relicenciar el proyecto grupal. | Se conservaron las evidencias y atribuciones. Verificar permisos antes de incluir esos materiales en una distribución de portafolio. |
| Media | OSV detectó `pip 26.1.2` en un entorno local previo, fuera del lock. El aviso afecta instalaciones desde índices maliciosos y tiene corrección en `26.2`. | El README incluye la actualización de pip en el entorno virtual. [GHSA-qwm4-qh6w-59xr](https://github.com/advisories/GHSA-qwm4-qh6w-59xr) |
| Alta si se despliega la demo | La demo contiene dependencias vulnerables deliberadas: Log4j Core `2.14.1` y Nest `@nestjs/common` y `@nestjs/core` `10.4.4`. | Son fuentes para evaluación estática. Se preservaron, y su ejecución queda fuera de las instrucciones de la CLI. [Avisos de Apache Log4j](https://logging.apache.org/log4j/2.x/security.html) · [Aviso de Nest Common](https://github.com/advisories/GHSA-cj7v-w2c7-cp7c) · [Aviso de Nest Core](https://github.com/advisories/GHSA-36xv-jgw5-4q75) |
| Alta si se acepta un modelo de origen no confiable | El cargador deserializa el modelo con pickle. La opción `--model` admite rutas alternativas. | El README limita el uso a modelos confiables. El modelo enviado se verificó frente a los metadatos y reportes antes de usarlo. [Documentación de pickle](https://docs.python.org/3/library/pickle.html) |
| Baja | Las rutas de compilación de LaTeX, los entornos virtuales y la copia de análisis externa existían localmente como archivos sin seguimiento. | Se excluyeron mediante `.gitignore`. Los PDF finales, sus fuentes y los artefactos de reproducción siguen versionados. |

No se identificaron credenciales reales, claves privadas, certificados sensibles ni archivos `.env` versionados mediante la inspección por patrones y contexto. Los valores con formato de token o contraseña provienen del generador sintético, del modelo entrenado con ese corpus o de ejemplos educativos congelados. Las coincidencias de IP privada o local corresponden a fixtures de prueba. La revisión evita imprimir coincidencias completas y no valida valores contra servicios. Los dos PDF actuales conservan su atribución original, sin adjuntos ni metadatos XMP. Las imágenes de gráficos conservan metadatos de software. El mayor archivo de trabajo versionado mide 678.641 bytes. En el historial, el mayor blob revisado es un modelo de 3.057.346 bytes.

## Archivos modificados y excluidos

| Archivos | Cambio |
| --- | --- |
| [README.md](../README.md) | Documentación técnica en inglés con instrucciones de instalación, escaneo, pruebas y reproducción, métricas, restricciones y autoría. |
| [.gitignore](../.gitignore) | Reglas para archivos de credenciales y entorno, cachés, compilados, IDE, temporales de LaTeX, destinos de escaneo local y reportes desechables. |
| `notebooks/01_SEMMA_Sample.ipynb`, `notebooks/04_SEMMA_Model.ipynb` | Una ruta cambiada en la salida de ejecución de cada notebook. Se comprobó la igualdad estructural de todo el contenido restante. |
| `notebooks/02_SEMMA_Explore.ipynb` | Se ejecutó la celda de inicialización con un kernel local y se registró su contador real. Las demás celdas, salidas y gráficos son los originales. |
| `reportes/{analisis.json,demo-local/analisis.json,externos/NodeGoat/analisis.json,externos/VAmPI/analisis.json}`, `reportes-docente/analisis.json`, `reportes-reproduccion/analisis.json` | Se cambió únicamente `root_path` a `.`. Hallazgos, evidencia, métricas y demás campos permanecen iguales. |
| `src/vulnminer/reporter.py`, `tests/test_quality.py` | El exportador JSON usa una raíz portable. La prueba existente de la CLI comprueba ese campo. |
| `scripts/01_generate_dataset.py`, `scripts/04_train_models.py`, `scripts/build_technical_report.py` | Los mensajes de generación muestran rutas relativas. El generador conserva el bloque de resultados en inglés y añade el crédito grupal al próximo informe generado, además de conservar la atribución anterior. |

Se comprobó que ninguna regla nueva coincide con un archivo ya rastreado. Entre los archivos locales excluidos están `.venv*`, `proyectos-analizar/`, auxiliares de LaTeX y salidas temporales de escaneo en `local-reports/`.

## Autoría y procedencia

El README acredita a Diana Carolina Guerra Coronel, Luis Alejandro Montufar Calvache, Paúl Moreno y Leonel Tipán. La portada grupal de [main.pdf](Informe_Overleaf/main.pdf) acredita a los cuatro mediante las formas abreviadas Diana Guerra, Alejandro Montufar, Paul Moreno y Leonel Tipan. La portada del [informe atribuido a Luis Alejandro](Informe_Overleaf/Laboratorio_1_VulnMiner.pdf) confirma su nombre completo. Para las formas completas que no constan en los documentos se usaron los nombres facilitados por Diana. Su contribución declarada abarca construcción y etiquetado del dataset, preparación de datos y construcción y entrenamiento del modelo supervisado. Las portadas y los metadatos originales de los PDF se preservaron.

El corpus de entrenamiento es sintético y su procedencia está en el generador y el manifiesto. Los fragmentos externos de VAmPI y NodeGoat tienen referencias por archivo y commit, hashes y copias de sus licencias MIT y Apache 2.0, respectivamente. En el árbol raíz fijado de NodeGoat figura `LICENSE` y no figura un archivo `NOTICE`. No se adoptó una licencia para el proyecto grupal. [Fuentes fijadas](../evaluation/external/sources.json) · [Licencia VAmPI](../evaluation/external/VAmPI/LICENSE) · [Licencia NodeGoat](../evaluation/external/NodeGoat/LICENSE)

La revisión consultó los metadatos de licencia en PyPI de los 55 pins de referencia. Se observaron licencias BSD, MIT, Apache, PSF y expresiones compuestas. Algunos proyectos omiten una expresión o un clasificador de licencia en el registro, por lo que esa revisión no certifica la redistribución de sus distribuciones binarias. El repositorio declara dependencias y excluye los entornos con las distribuciones instaladas. [PyPI](https://pypi.org/)

## Integridad y resultados

| Evidencia comprobada | Resultado |
| --- | --- |
| CSV y resumen EDA | 1.069 registros, 729 vulnerables y 340 no vulnerables. Particiones de 637, 230 y 202. |
| Comparación y selección | Regresión logística L2, SVM lineal y Random Forest. Selección en validación de regresión logística L2 con C = 2.0. |
| Prueba sintética | F1 binario de 0,96 y F1 macro multietiqueta de 0,7645. |
| Evaluación externa | 12 fragmentos, F1 binario de 0,7778 y F1 macro de 0,0 en categorías con soporte. |
| Integridad del dataset, el modelo y la evidencia | SHA-256 del CSV y del modelo idénticos a los originales y congruentes con sus manifiestos y reportes. Las métricas y los snapshots externos siguen intactos. |
| Dependencias | OSV devolvió cero coincidencias para los 55 pins del lock de Python, una para pip en el entorno anterior y avisos de tres componentes fijados de la demo. Los rangos npm `axios` y `lodash` y sus transitivas carecen de una resolución fijada para auditar. [OSV](https://google.github.io/osv.dev/post-v1-querybatch/) |

La evaluación externa es acotada y las etiquetas negativas se ciñen a los fragmentos anotados. El análisis es estático y los resultados requieren revisión humana. El prototipo no está validado como único control de seguridad en producción. [Evaluación sintética](../data/processed/assessment_results.json) · [Evaluación externa](../data/processed/external_assessment.json)

## Verificación técnica

- **Instalación.** Se instaló `requirements-dev.txt` desde PyPI y el paquete en modo editable en un entorno virtual nuevo con Windows x64, Python 3.13.14 y pip 26.3.1. `pip check` no encontró incompatibilidades. El primer intento falló por la longitud de ruta de Windows y la instalación se completó desde una ruta temporal corta. El entorno histórico fijado para Python 3.14 no se reinstaló.
- **Pruebas.** La primera corrida obtuvo 12 de 13 porque el notebook Explore tenía una celda de inicialización con contador nulo desde el commit público. Se ejecutó esa celda con un kernel local. La segunda corrida de `python -m unittest discover -s tests -v` pasó **13 de 13**.
- **CLI y reportes.** Se ejecutó el comando de escaneo instalado en modo editable. Analizó **11 archivos**, produjo **17 hallazgos potenciales** y generó JSON y HTML. Los hallazgos completos, el resumen y los metadatos del modelo coincidieron con el JSON de referencia. El nuevo JSON incluyó una raíz relativa. Los servicios y fragmentos vulnerables se trataron como datos durante el escaneo.
- **Generador de documentación.** Se generó el informe técnico en una copia temporal a partir de los artefactos vigentes. Se verificaron los créditos de portada y que la regeneración dejaba idéntico el bloque de resultados del README. El modelo no se reentrenó y los PDF académicos originales quedaron preservados.
- **Revisión final.** Los destinos locales del README existen y las referencias externas a OWASP, CWE, SAS, Python y las licencias fijadas abren. El escaneo final del árbol de trabajo ya no encontró los patrones de rutas locales. El historial preservado sigue conteniendo las coincidencias descritas.

## Antes de compartir el repositorio

- [x] Autoría y contribución personal documentadas con atribución original preservada.
- [x] Dataset, modelo, notebooks ejecutados y resultados académicos conservados.
- [x] Instalación en entorno limpio, 13 pruebas, CLI y exportaciones JSON y HTML verificadas.
- [x] Rutas locales retiradas de las evidencias actuales y prevención añadida al exportador y a los mensajes de generación.
- [x] Historial anterior y archivos académicos preservados durante la auditoría.
- [ ] Confirmar con los autores y los titulares de derechos la redistribución del trabajo, los logos institucionales y la evidencia con fragmentos de `productos-categorias-espam`.
- [ ] Decidir con el titular si se quiere retirar el correo personal y las rutas del historial público. La decisión requiere autorización específica antes de reescribir o publicar una rama.
