"""Fase 1 SEMMA (Sample): Generación reproducible del dataset etiquetado, particiones y documentación.

Construye un dataset sintético reproducible (mínimo 500 registros y 100 seguros)
con ejemplos de Python, Java, JavaScript, TypeScript y archivos de configuración
(YAML, properties, Dockerfile, docker-compose, package.json, requirements.txt, pom.xml).
Separa familias estructurales completas aproximadamente 60/20/20, sin duplicados normalizados.
"""

from __future__ import annotations

import csv
import hashlib
import inspect
import json
import random
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from vulnminer.catalog import (
    ALL_CATALOG,
    CWE_OWASP_MAPPING,
    EVALUATED_LABELS,
    NON_EVALUATED_LABELS,
)
from vulnminer.data_quality import code_hash, validate_partitions

SEED = 20261126
rng = random.Random(SEED)

ENTITIES = [
    "user", "order", "invoice", "account", "patient", "shipment",
    "ticket", "payment", "profile", "document", "contract", "wallet",
    "booking", "subscription", "report", "customer", "device", "policy",
]
FIELDS = ["email", "status", "address", "phone", "title", "notes", "category", "region"]
TABLES = ["users", "orders", "invoices", "accounts", "patients", "shipments", "payments", "tickets", "bookings"]
ROUTES = ["api/v1", "api/v2", "internal", "v1/service", "rest"]
HOSTS = ["http://169.254.169.254/latest/meta-data/", "https://partner.internal", "http://inventory-svc:8080"]
SECRETS = [
    "super_secret_jwt_2025!", "ProdApiKey_9981273x", "AdminPass#2026!",
    "sk_live_51NxYzAbCdEfGhIj", "my-hardcoded-signing-key-1234", "db_root_password_prod",
]
WEAK_DEPS_PY = ["pyyaml>=3.12", "urllib3", "django==2.2.1", "requests>=2.0", "flask", "cryptography==2.8"]
WEAK_DEPS_JS = ['"lodash": "*"', '"axios": "^0.19.0"', '"express": "latest"', '"jsonwebtoken": "8.5.0"']
WEAK_DEPS_JAVA = ["log4j-core:2.14.1", "spring-boot-starter-web:2.3.0.RELEASE", "jackson-databind:2.9.8"]
SAFE_DEPS_PY = ["fastapi==0.115.6", "pydantic==2.10.3", "uvicorn==0.34.0", "sqlalchemy==2.0.36", "httpx==0.28.1"]
SAFE_DEPS_JS = ['"express": "4.21.2"', '"helmet": "8.0.0"', '"zod": "3.24.1"', '"bcryptjs": "2.4.3"']
SAFE_DEPS_JAVA = ["spring-boot-starter-web:3.4.1", "spring-boot-starter-security:3.4.1", "jackson-databind:2.18.2"]


def _pick(seq):
    return rng.choice(seq)


_last_template_index = 0


def _pick_template(variants):
    """Registra la variante estructural antes de asignar particiones."""
    global _last_template_index
    _last_template_index = rng.randrange(len(variants))
    return variants[_last_template_index]


def _var_suffix():
    return rng.choice(["", "Id", "_ref", "Data", "Info", "Record", "Item"])


# =====================================================================
# GENERADORES DE SNIPPETS VULNERABLES (con alta diversidad léxica)
# =====================================================================

def gen_bola_vuln(lang: str) -> tuple[str, list[str], str, str]:
    ent = _pick(ENTITIES)
    route = _pick(ROUTES)
    suf = _var_suffix()
    if lang == "python":
        variants = [
            f'@app.get("/{route}/{ent}s/{{{ent}_id}}")\ndef get_{ent}({ent}_id: int, db=Depends(get_db)):\n    record = db.query({ent.title()}).filter({ent.title()}.id == {ent}_id).first()\n    return record',
            f'@router.delete("/{route}/{ent}s/{{item_id}}")\nasync def delete_{ent}(item_id: str):\n    doc = await {ent}_repo.find_by_id(item_id)\n    await {ent}_repo.remove(doc.id)\n    return {{"deleted": item_id}}',
            f'def fetch_{ent}{suf}(request, pk):\n    obj = {ent.title()}.objects.get(id=pk)\n    return JsonResponse(obj.to_dict())',
        ]
    elif lang == "typescript":
        variants = [
            f'@Get("{ent}s/:id")\nasync findOne(@Param("id") id: string) {{\n  return this.{ent}Service.findById(id);\n}}',
            f'@Put("/{route}/{ent}s/:{ent}Id")\nasync update{ent.title()}(@Param("{ent}Id") id: string, @Body() dto: UpdateDto) {{\n  return await this.{ent}Repository.update(id, dto);\n}}',
            f'router.get("/{route}/{ent}s/:id", async (req: Request, res: Response) => {{\n  const item = await {ent}Model.findById(req.params.id);\n  res.json(item);\n}});',
        ]
    elif lang == "javascript":
        variants = [
            f'app.get("/{route}/{ent}s/:id", async (req, res) => {{\n  const data = await db.{ent}s.findOne({{ where: {{ id: req.params.id }} }});\n  return res.status(200).json(data);\n}});',
            f'router.delete("/{ent}s/:id", async (req, res) => {{\n  await {ent.title()}.deleteOne({{ _id: req.params.id }});\n  res.json({{ ok: true }});\n}});',
        ]
    else:  # java
        variants = [
            f'@GetMapping("/{route}/{ent}s/{{id}}")\npublic ResponseEntity<{ent.title()}> get{ent.title()}(@PathVariable Long id) {{\n    return ResponseEntity.ok({ent}Repository.findById(id).orElseThrow());\n}}',
            f'@DeleteMapping("/{ent}s/{{id}}")\npublic void remove{ent.title()}(@PathVariable Long id) {{\n    {ent}Service.deleteById(id);\n}}',
        ]
    return _pick_template(variants), ["A01:2025", "API1:2023"], "CWE-639", "BOLA / IDOR"


def gen_mass_assignment_vuln(lang: str) -> tuple[str, list[str], str, str]:
    ent = _pick(ENTITIES)
    route = _pick(ROUTES)
    if lang == "python":
        variants = [
            f'@app.patch("/{route}/{ent}s/{{uid}}")\ndef patch_{ent}(uid: int, payload: dict, db=Depends(get_db)):\n    obj = db.query({ent.title()}).get(uid)\n    for k, v in payload.items():\n        setattr(obj, k, v)\n    db.commit()\n    return obj',
            f'@router.post("/{ent}s/update")\ndef update_{ent}_fields(request):\n    data = request.json\n    {ent.title()}.objects.filter(id=data["id"]).update(**data)\n    return {{"status": "updated"}}',
        ]
    elif lang == "typescript":
        variants = [
            f'@Patch("{ent}s/:id")\nasync update(@Param("id") id: string, @Body() body: any) {{\n  return this.{ent}Repo.save({{ id, ...body }});\n}}',
            f'router.put("/{route}/{ent}s/:id", async (req: Request, res: Response) => {{\n  const updated = await {ent}Model.findByIdAndUpdate(req.params.id, req.body, {{ new: true }});\n  res.json(updated);\n}});',
        ]
    elif lang == "javascript":
        variants = [
            f'app.put("/{route}/{ent}s/:id", async (req, res) => {{\n  const user = await {ent.title()}.findByPk(req.params.id);\n  Object.assign(user, req.body);\n  await user.save();\n  res.json(user);\n}});',
            f'router.post("/{ent}s", async (req, res) => {{\n  const created = await {ent.title()}.create({{ ...req.body }});\n  res.status(201).json(created);\n}});',
        ]
    else:  # java
        variants = [
            f'@PutMapping("/{route}/{ent}s/{{id}}")\npublic {ent.title()} update{ent.title()}(@PathVariable Long id, @RequestBody {ent.title()} entity) {{\n    BeanUtils.copyProperties(entity, {ent}Repo.findById(id).get());\n    return {ent}Repo.save(entity);\n}}',
            f'@PostMapping("/{ent}s/register")\npublic {ent.title()} create(@RequestBody {ent.title()} rawModel) {{\n    return {ent}Repository.save(rawModel);\n}}',
        ]
    return _pick_template(variants), ["A01:2025", "API3:2023"], "CWE-915", "Mass Assignment / BOPLA"


def gen_ssrf_vuln(lang: str) -> tuple[str, list[str], str, str]:
    ent = _pick(ENTITIES)
    route = _pick(ROUTES)
    if lang == "python":
        variants = [
            f'@app.post("/{route}/{ent}/webhook")\ndef trigger_webhook(callback_url: str):\n    resp = requests.get(callback_url, timeout=10)\n    return {{"code": resp.status_code, "body": resp.text}}',
            f'def fetch_remote_{ent}(request):\n    target_url = request.args.get("url")\n    response = urllib.request.urlopen(target_url)\n    return response.read()',
        ]
    elif lang == "typescript":
        variants = [
            f'@Get("{ent}/preview")\nasync previewExternal(@Query("targetUrl") targetUrl: string) {{\n  const res = await axios.get(targetUrl);\n  return res.data;\n}}',
            f'router.post("/{route}/fetch", async (req: Request, res: Response) => {{\n  const upstream = await fetch(req.body.endpointUrl);\n  res.send(await upstream.text());\n}});',
        ]
    elif lang == "javascript":
        variants = [
            f'app.get("/{route}/proxy", async (req, res) => {{\n  const result = await axios.get(req.query.url);\n  res.send(result.data);\n}});',
            f'router.post("/webhook-test", async (req, res) => {{\n  const r = await fetch(req.body.callback);\n  res.json({{ status: r.status }});\n}});',
        ]
    else:  # java
        variants = [
            f'@GetMapping("/{route}/fetch")\npublic String fetchRemote(@RequestParam String url) {{\n    RestTemplate restTemplate = new RestTemplate();\n    return restTemplate.getForObject(url, String.class);\n}}',
            f'@PostMapping("/avatar/import")\npublic byte[] downloadAvatar(@RequestBody Map<String, String> body) throws Exception {{\n    return new URL(body.get("imageUrl")).openStream().readAllBytes();\n}}',
        ]
    return _pick_template(variants), ["A01:2025", "API7:2023"], "CWE-918", "SSRF"


def gen_injection_vuln(lang: str) -> tuple[str, list[str], str, str]:
    tbl = _pick(TABLES)
    fld = _pick(FIELDS)
    if lang == "python":
        variants = [
            f'def find_{tbl}(cursor, term):\n    query = f"SELECT * FROM {tbl} WHERE {fld} = \'{{term}}\'"\n    cursor.execute(query)\n    return cursor.fetchall()',
            f'def export_{tbl}(filename):\n    cmd = "tar -czf /tmp/out.tar.gz " + filename\n    subprocess.Popen(cmd, shell=True)\n    return True',
            f'def search_{tbl}(conn, filter_val):\n    sql = "SELECT id, {fld} FROM {tbl} WHERE {fld} LIKE \'%" + filter_val + "%\'"\n    return conn.execute(sql).fetchall()',
        ]
    elif lang == "typescript":
        variants = [
            f'async search{tbl.title()}(term: string) {{\n  const sql = `SELECT * FROM {tbl} WHERE {fld} = \'${{term}}\'`;\n  return this.dataSource.query(sql);\n}}',
            f'export function runDiag(host: string) {{\n  return child_process.execSync("ping -c 1 " + host).toString();\n}}',
        ]
    elif lang == "javascript":
        variants = [
            f'app.get("/search/{tbl}", async (req, res) => {{\n  const q = "SELECT * FROM {tbl} WHERE {fld} = \'" + req.query.q + "\'";\n  const rows = await pool.query(q);\n  res.json(rows);\n}});',
            f'function convertFile(userFile) {{\n  exec("convert " + userFile + " out.png", (err, stdout) => console.log(stdout));\n}}',
        ]
    else:  # java
        variants = [
            f'public List<Object> findBy{fld.title()}(String input) throws Exception {{\n    Statement stmt = connection.createStatement();\n    ResultSet rs = stmt.executeQuery("SELECT * FROM {tbl} WHERE {fld} = \'" + input + "\'");\n    return mapRows(rs);\n}}',
            f'public Process runDiagnostic(String host) throws Exception {{\n    return Runtime.getRuntime().exec("sh -c ping -c 2 " + host);\n}}',
        ]
    cwe = "CWE-78" if any(k in variants[0].lower() for k in ["exec", "subprocess", "ping"]) else "CWE-89"
    code = _pick_template(variants)
    cwe = "CWE-78" if any(k in code.lower() for k in ["subprocess", "exec(", "execsync", "getruntime"]) else "CWE-89"
    return code, ["A05:2025"], cwe, "Injection (SQLi / OS Command)"


def gen_crypto_vuln(lang: str) -> tuple[str, list[str], str, str]:
    sec = _pick(SECRETS)
    ent = _pick(ENTITIES)
    if lang == "python":
        variants = [
            f'def hash_password(raw_password: str) -> str:\n    return hashlib.md5(raw_password.encode()).hexdigest()',
            f'JWT_SECRET_KEY = "{sec}"\nDB_PASSWORD = "{sec}"\ndef sign_{ent}_payload(data):\n    return hashlib.sha1((data + JWT_SECRET_KEY).encode()).hexdigest()',
            f'def encrypt_token(plain: bytes, key: bytes):\n    cipher = AES.new(key, AES.MODE_ECB)\n    return cipher.encrypt(plain)',
        ]
    elif lang == "typescript":
        variants = [
            f'const API_SECRET = "{sec}";\nexport function hashPass(pwd: string): string {{\n  return crypto.createHash("md5").update(pwd).digest("hex");\n}}',
            f'export function encrypt{ent.title()}(data: string) {{\n  const cipher = crypto.createCipheriv("des-ecb", "12345678", null);\n  return cipher.update(data, "utf8", "hex");\n}}',
        ]
    elif lang == "javascript":
        variants = [
            f'const HARDCODED_API_KEY = "{sec}";\nfunction digestPassword(pw) {{\n  return crypto.createHash("sha1").update(pw).digest("hex");\n}}',
            f'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";\nconst secret = "{sec}";',
        ]
    else:  # java
        variants = [
            f'private static final String SECRET_KEY = "{sec}";\npublic byte[] hashPwd(String pwd) throws Exception {{\n    MessageDigest md = MessageDigest.getInstance("MD5");\n    return md.digest(pwd.getBytes());\n}}',
            f'public Cipher createCipher() throws Exception {{\n    return Cipher.getInstance("AES/ECB/PKCS5Padding");\n}}',
        ]
    code = _pick_template(variants)
    cwe = "CWE-327" if any(k in code.lower() for k in ["md5", "sha1", "ecb", "des"]) else "CWE-798"
    return code, ["A04:2025"], cwe, "Cryptographic Failure"


def gen_auth_vuln(lang: str) -> tuple[str, list[str], str, str]:
    sec = _pick(SECRETS)
    if lang == "python":
        variants = [
            f'def decode_user_token(token: str):\n    payload = jwt.decode(token, options={{"verify_signature": False}})\n    return payload["sub"]',
            f'@app.post("/auth/login")\ndef login(username: str, password: str):\n    if username == "admin" and password == "{sec}":\n        return {{"token": jwt.encode({{"sub": username}}, "secret", algorithm="none")}}',
        ]
    elif lang == "typescript":
        variants = [
            f'export function parseAuthHeader(authHeader: string) {{\n  const token = authHeader.replace("Bearer ", "");\n  return jwt.decode(token);\n}}',
            f'const decoded = jwt.verify(token, "{sec}", {{ algorithms: ["none", "HS256"] }});\nreq.user = decoded;',
        ]
    elif lang == "javascript":
        variants = [
            f'function verifySession(req, res, next) {{\n  const token = req.headers.authorization;\n  req.user = jwt.decode(token);\n  next();\n}}',
            f'app.post("/login", (req, res) => {{\n  if (req.body.password == user.password) {{\n    return res.json({{ token: jwt.sign({{ id: user.id }}, "{sec}") }});\n  }}\n}});',
        ]
    else:  # java
        variants = [
            f'public Claims parseToken(String jwtToken) {{\n    return Jwts.parser().parseClaimsJwt(jwtToken).getBody();\n}}',
            f'public boolean authenticate(String user, String pass) {{\n    if ("admin".equals(user) && "{sec}".equals(pass)) return true;\n    return false;\n}}',
        ]
    code = _pick_template(variants)
    cwe = "CWE-347" if "jwt" in code.lower() else "CWE-287"
    return code, ["A07:2025", "API2:2023"], cwe, "Broken Authentication"


def gen_misconfig_vuln(lang: str) -> tuple[str, list[str], str, str]:
    sec = _pick(SECRETS)
    if lang == "config":
        variants = [
            f'management:\n  endpoints:\n    web:\n      exposure:\n        include: "*"\n  endpoint:\n    health:\n      show-details: always\nspring:\n  security:\n    user:\n      password: {sec}',
            f'server:\n  error:\n    include-stacktrace: always\n    include-message: always\ncors:\n  allowed-origins: "*"\n  allow-credentials: true',
            f'FROM python:3.11\nUSER root\nWORKDIR /app\nCOPY . .\nENV FLASK_DEBUG=1\nCMD ["python", "app.py"]',
            f'version: "3.8"\nservices:\n  api:\n    image: node:latest\n    privileged: true\n    environment:\n      - DEBUG=true\n      - JWT_SECRET={sec}',
            f'debug=true\nspring.h2.console.enabled=true\nmanagement.endpoints.web.exposure.include=*\nspring.datasource.password={sec}',
        ]
    elif lang == "python":
        variants = [
            f'app.add_middleware(\n    CORSMiddleware,\n    allow_origins=["*"],\n    allow_credentials=True,\n    allow_methods=["*"],\n    allow_headers=["*"],\n)',
            f'if __name__ == "__main__":\n    app.run(host="0.0.0.0", port=5000, debug=True)',
        ]
    elif lang == "typescript":
        variants = [
            f'app.enableCors({{\n  origin: "*",\n  credentials: true,\n  methods: "GET,HEAD,PUT,PATCH,POST,DELETE",\n}});',
        ]
    elif lang == "javascript":
        variants = [
            f'app.use(cors({{ origin: "*", credentials: true }}));\napp.set("env", "development");',
        ]
    else:  # java
        variants = [
            f'@CrossOrigin(origins = "*", allowCredentials = "true")\n@RestController\npublic class PublicApiController {{ }}',
            f'http.csrf().disable().authorizeHttpRequests().anyRequest().permitAll();',
        ]
    code = _pick_template(variants)
    if "cors" in code.lower() or "crossorigin" in code.lower():
        cwe = "CWE-942"
    elif "user root" in code.lower() or "privileged: true" in code.lower():
        cwe = "CWE-250"
    else:
        cwe = "CWE-215"
    return code, ["A02:2025", "API8:2023"], cwe, "Security Misconfiguration"


def gen_resource_vuln(lang: str) -> tuple[str, list[str], str, str]:
    ent = _pick(ENTITIES)
    route = _pick(ROUTES)
    if lang == "python":
        variants = [
            f'@app.get("/{route}/{ent}s")\ndef list_all_{ent}s(limit: int = 1000000, db=Depends(get_db)):\n    return db.query({ent.title()}).limit(limit).all()',
            f'@router.post("/{route}/{ent}s/bulk-export")\ndef export_all(size: int):\n    return [generate_pdf(i) for i in range(size)]',
        ]
    elif lang == "typescript":
        variants = [
            f'@Get("{ent}s")\nasync findAll(@Query("limit") limit: number) {{\n  return this.{ent}Repo.find({{ take: limit }});\n}}',
        ]
    elif lang == "javascript":
        variants = [
            f'app.get("/{route}/{ent}s", async (req, res) => {{\n  const pageSize = parseInt(req.query.size) || 999999;\n  const items = await {ent.title()}.find().limit(pageSize);\n  res.json(items);\n}});',
            f'app.use(express.json({{ limit: "500mb" }}));',
        ]
    else:  # java
        variants = [
            f'@GetMapping("/{route}/{ent}s")\npublic List<{ent.title()}> getAll(@RequestParam int size) {{\n    return {ent}Repository.findAll(PageRequest.of(0, size)).getContent();\n}}',
        ]
    return _pick_template(variants), ["A02:2025", "API4:2023"], "CWE-770", "Unrestricted Resource Consumption"


def gen_supply_chain_vuln(lang: str) -> tuple[str, list[str], str, str]:
    if lang == "config":
        variants = [
            f'fastapi\n{_pick(WEAK_DEPS_PY)}\n{_pick(WEAK_DEPS_PY)}\nrequests\npyyaml',
            f'{{\n  "name": "{_pick(ENTITIES)}-service",\n  "dependencies": {{\n    {_pick(WEAK_DEPS_JS)},\n    {_pick(WEAK_DEPS_JS)}\n  }}\n}}',
            f'<dependency>\n  <groupId>org.apache.logging.log4j</groupId>\n  <artifactId>log4j-core</artifactId>\n  <version>2.14.1</version>\n</dependency>',
            f'FROM node:latest\nRUN curl -sSL http://untrusted.example.com/setup.sh | sh\nCOPY . /app\nCMD ["npm", "start"]',
        ]
    elif lang == "python":
        variants = [
            f'def load_plugin_config(raw_yaml: str):\n    return yaml.load(raw_yaml, Loader=yaml.UnsafeLoader)',
        ]
    elif lang == "javascript":
        variants = [
            f'const plugin = require(req.body.moduleName);\nreturn plugin.init();',
        ]
    elif lang == "typescript":
        variants = [
            f'export async function loadRemoteModule(pkg: string) {{\n  return await import(pkg);\n}}',
        ]
    else:
        variants = [
            f'<dependency>\n  <groupId>com.fasterxml.jackson.core</groupId>\n  <artifactId>jackson-databind</artifactId>\n  <version>2.9.8</version>\n</dependency>',
        ]
    code = _pick_template(variants)
    if lang == "python":
        return code, ["A08:2025"], "CWE-502", "Insecure Deserialization"
    return code, ["A03:2025"], "CWE-1104", "Supply Chain Failure"


def gen_exception_vuln(lang: str) -> tuple[str, list[str], str, str]:
    ent = _pick(ENTITIES)
    if lang == "python":
        variants = [
            f'@app.get("/api/{ent}s/{{id}}")\ndef read_{ent}(id: str):\n    try:\n        return service.load(id)\n    except Exception as e:\n        return JSONResponse(status_code=500, content={{"error": str(e), "trace": traceback.format_exc()}})',
            f'def process_{ent}(payload):\n    try:\n        validate_and_charge(payload)\n    except Exception:\n        pass',
        ]
    elif lang == "typescript":
        variants = [
            f'try {{\n  return await this.{ent}Service.execute(dto);\n}} catch (err: any) {{\n  return res.status(500).json({{ message: err.message, stack: err.stack }});\n}}',
            f'try {{\n  await this.auditService.verify(id);\n}} catch (e) {{\n  // ignore error\n}}',
        ]
    elif lang == "javascript":
        variants = [
            f'app.use((err, req, res, next) => {{\n  res.status(500).send({{ error: err.message, stack: err.stack }});\n}});',
            f'try {{ verifySignature(payload); }} catch (e) {{ }}',
        ]
    else:  # java
        variants = [
            f'try {{\n    return {ent}Service.process(req);\n}} catch (Exception ex) {{\n    ex.printStackTrace();\n    return ResponseEntity.status(500).body(ex.toString());\n}}',
            f'try {{\n    securityCheck(token);\n}} catch (Exception e) {{\n}}',
        ]
    code = _pick_template(variants)
    cwe = "CWE-209" if any(k in code.lower() for k in ["trace", "stack", "str(e)", "tostring"]) else "CWE-390"
    return code, ["A10:2025"], cwe, "Mishandling of Exceptional Conditions"


# =====================================================================
# GENERADORES DE SNIPPETS SEGUROS (NO VULNERABLES)
# =====================================================================

def gen_secure_snippet(lang: str) -> tuple[str, list[str], str, str]:
    ent = _pick(ENTITIES)
    tbl = _pick(TABLES)
    fld = _pick(FIELDS)
    route = _pick(ROUTES)
    if lang == "python":
        variants = [
            f'@app.get("/{route}/{ent}s/{{{ent}_id}}")\ndef get_{ent}({ent}_id: int, current_user=Depends(get_current_user), db=Depends(get_db)):\n    record = db.query({ent.title()}).filter({ent.title()}.id == {ent}_id, {ent.title()}.owner_id == current_user.id).first()\n    if not record:\n        raise HTTPException(status_code=403, detail="Forbidden")\n    return record',
            f'def find_{tbl}(cursor, term: str):\n    cursor.execute("SELECT id, {fld} FROM {tbl} WHERE {fld} = %s", (term,))\n    return cursor.fetchall()',
            f'def hash_password(raw_password: str) -> str:\n    return bcrypt.hashpw(raw_password.encode(), bcrypt.gensalt(rounds=12)).decode()',
            f'def decode_user_token(token: str):\n    secret = os.environ["JWT_SECRET"]\n    return jwt.decode(token, secret, algorithms=["HS256"], options={{"verify_exp": True}})',
            f'ALLOWED_HOSTS = {{"api.trusted-partner.com"}}\ndef fetch_partner(url: str):\n    parsed = urlparse(url)\n    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:\n        raise ValueError("Host not allowed")\n    return requests.get(url, timeout=5)',
            f'@app.get("/{route}/{ent}s")\ndef list_{ent}s(limit: int = Query(default=20, ge=1, le=100), db=Depends(get_db)):\n    return db.query({ent.title()}).limit(limit).all()',
            f'try:\n    return service.load({ent}_id)\nexcept DomainError:\n    logger.exception("Failed to load {ent}")\n    raise HTTPException(status_code=500, detail="Internal server error")',
            f'app.add_middleware(CORSMiddleware, allow_origins=["https://app.espe.edu.ec"], allow_methods=["GET", "POST"])',
        ]
    elif lang == "typescript":
        variants = [
            f'@UseGuards(JwtAuthGuard)\n@Get("{ent}s/:id")\nasync findOne(@Param("id") id: string, @Req() req: AuthRequest) {{\n  return this.{ent}Service.findOneForOwner(id, req.user.id);\n}}',
            f'@Patch("{ent}s/:id")\nasync update(@Param("id") id: string, @Body(new ValidationPipe({{ whitelist: true, forbidNonWhitelisted: true }})) dto: Update{ent.title()}Dto) {{\n  return this.{ent}Repo.update({{ id }}, {{ {fld}: dto.{fld} }});\n}}',
            f'async search{tbl.title()}(term: string) {{\n  return this.dataSource.query("SELECT id, {fld} FROM {tbl} WHERE {fld} = $1", [term]);\n}}',
            f'export function verifyJwt(token: string) {{\n  const secret = process.env.JWT_SECRET!;\n  return jwt.verify(token, secret, {{ algorithms: ["HS256"] }});\n}}',
            f'app.enableCors({{ origin: ["https://portal.espe.edu.ec"], credentials: false }});',
            f'@Get("{ent}s")\nasync list(@Query("limit") limit = 20) {{\n  const safeLimit = Math.min(Math.max(Number(limit) || 20, 1), 100);\n  return this.{ent}Repo.find({{ take: safeLimit }});\n}}',
        ]
    elif lang == "javascript":
        variants = [
            f'app.get("/{route}/{ent}s/:id", requireAuth, async (req, res) => {{\n  const item = await {ent.title()}.findOne({{ where: {{ id: req.params.id, userId: req.user.id }} }});\n  if (!item) return res.status(404).json({{ error: "Not found" }});\n  res.json(item);\n}});',
            f'const rows = await pool.query("SELECT id, {fld} FROM {tbl} WHERE {fld} = $1", [req.query.q]);',
            f'const hashed = await bcrypt.hash(password, 12);',
            f'app.use(helmet());\napp.use(rateLimit({{ windowMs: 15 * 60 * 1000, max: 100 }}));\napp.use(express.json({{ limit: "1mb" }}));',
            f'try {{\n  await processOrder(req.body);\n}} catch (err) {{\n  logger.error("Order failed", {{ requestId: req.id }});\n  res.status(500).json({{ error: "Unexpected error" }});\n}}',
        ]
    elif lang == "java":
        variants = [
            f'@PreAuthorize("hasRole(\'USER\')")\n@GetMapping("/{route}/{ent}s/{{id}}")\npublic ResponseEntity<{ent.title()}> get{ent.title()}(@PathVariable Long id, Principal principal) {{\n    return {ent}Repository.findByIdAndOwner(id, principal.getName()).map(ResponseEntity::ok).orElse(ResponseEntity.status(403).build());\n}}',
            f'PreparedStatement ps = connection.prepareStatement("SELECT id, {fld} FROM {tbl} WHERE {fld} = ?");\nps.setString(1, input);\nResultSet rs = ps.executeQuery();',
            f'PasswordEncoder encoder = new BCryptPasswordEncoder(12);\nString encoded = encoder.encode(rawPassword);',
            f'@GetMapping("/{route}/{ent}s")\npublic Page<{ent.title()}> list(@RequestParam(defaultValue = "20") @Max(100) int size) {{\n    return {ent}Repository.findAll(PageRequest.of(0, Math.min(size, 100)));\n}}',
            f'try {{\n    return ResponseEntity.ok({ent}Service.run(dto));\n}} catch (BusinessException ex) {{\n    log.warn("Business rule error: {{}}", ex.getCode());\n    return ResponseEntity.badRequest().body("Request could not be processed");\n}}',
        ]
    else:  # config
        variants = [
            f'management:\n  endpoints:\n    web:\n      exposure:\n        include: "health"\n  endpoint:\n    health:\n      show-details: never\nserver:\n  error:\n    include-stacktrace: never',
            f'FROM python:3.11.11-slim@sha256:abcdef1234567890\nRUN useradd -m appuser\nUSER appuser\nWORKDIR /app\nCOPY --chown=appuser:appuser . .\nCMD ["uvicorn", "app.main:app", "--host", "0.0.0.0"]',
            f'{_pick(SAFE_DEPS_PY)}\n{_pick(SAFE_DEPS_PY)}\n{_pick(SAFE_DEPS_PY)}',
            f'{{\n  "name": "{ent}-service",\n  "dependencies": {{\n    {_pick(SAFE_DEPS_JS)},\n    {_pick(SAFE_DEPS_JS)}\n  }}\n}}',
            f'spring.datasource.password=${{DB_PASSWORD}}\nserver.error.include-stacktrace=never\ncors.allowed-origins=https://app.espe.edu.ec',
        ]
    return _pick_template(variants), [], "NONE", "Secure / Non-Vulnerable"


def build_dataset() -> list[dict]:
    generators = [
        ("bola", gen_bola_vuln, ["python", "typescript", "javascript", "java"], 95),
        ("mass_assignment", gen_mass_assignment_vuln, ["python", "typescript", "javascript", "java"], 85),
        ("ssrf", gen_ssrf_vuln, ["python", "typescript", "javascript", "java"], 80),
        ("injection", gen_injection_vuln, ["python", "typescript", "javascript", "java"], 105),
        ("crypto", gen_crypto_vuln, ["python", "typescript", "javascript", "java"], 90),
        ("auth", gen_auth_vuln, ["python", "typescript", "javascript", "java"], 90),
        ("misconfig", gen_misconfig_vuln, ["config", "python", "typescript", "javascript", "java"], 95),
        ("resource", gen_resource_vuln, ["python", "typescript", "javascript", "java"], 75),
        ("supply_chain", gen_supply_chain_vuln, ["config", "python", "typescript", "javascript", "java"], 70),
        ("exception", gen_exception_vuln, ["python", "typescript", "javascript", "java"], 75),
        ("secure", gen_secure_snippet, ["python", "typescript", "javascript", "java", "config"], 340),
    ]

    rng.seed(SEED)
    seen_codes: set[str] = set()
    records: list[dict] = []
    for gen_name, gen_fn, langs, target_count in generators:
        created = 0
        for _ in range(target_count * 60):
            if created >= target_count:
                break
            lang = _pick(langs)
            code, labels, cwe, vuln_type = gen_fn(lang)
            digest = code_hash(code)
            if digest in seen_codes:
                continue
            seen_codes.add(digest)
            family = f"{gen_name}:{lang}:v{_last_template_index + 1}"
            _, line = inspect.getsourcelines(gen_fn)
            records.append({
                "id": f"REC-{len(records) + 1:04d}",
                "project_origin": f"synthetic::{family}",
                "template_family": family,
                "generator": gen_name,
                "split": "",
                "source": "Caso sintético controlado; no extraído de un repositorio externo",
                "source_reference": f"scripts/01_generate_dataset.py#L{line}",
                "label_rationale": f"Plantilla {family}: {vuln_type}; controles y etiquetas definidos en el generador",
                "language": lang,
                "file_type": "config" if lang == "config" else "source",
                "is_vulnerable": int(bool(labels)),
                "vuln_type": vuln_type,
                "cwe_id": cwe,
                "owasp_2025": ";".join(l for l in labels if l.startswith("A") and not l.startswith("API")),
                "owasp_api_2023": ";".join(l for l in labels if l.startswith("API")),
                "labels": ";".join(labels),
                "code_sha256": digest,
                "code": str(code).strip(),
            })
            created += 1

    # Una familia completa pertenece a una sola partición. Los nombres no simulan repositorios.
    by_generator = defaultdict(lambda: defaultdict(int))
    for record in records:
        by_generator[record["generator"]][record["template_family"]] += 1
    assignment = {}
    split_rng = random.Random(SEED)
    for name, family_counts in sorted(by_generator.items()):
        families = sorted(family_counts)
        split_rng.shuffle(families)
        families.sort(key=lambda family: -family_counts[family])
        if len(families) < 3:
            raise ValueError(f"Se necesitan tres familias para {name}")
        total = sum(family_counts.values())
        targets = {"train": total * 0.6, "val": total * 0.2, "test": total * 0.2}
        counts = dict.fromkeys(targets, 0)
        for i, family in enumerate(families):
            split = ("train", "val", "test")[i] if i < 3 else max(targets, key=lambda key: targets[key] - counts[key])
            assignment[family] = split
            counts[split] += family_counts[family]
    for record in records:
        record["split"] = assignment[record["template_family"]]
    rng.shuffle(records)
    validate_partitions(records)
    return records


def main() -> None:
    raw_dir = ROOT / "data" / "raw"
    proc_dir = ROOT / "data" / "processed"
    raw_dir.mkdir(parents=True, exist_ok=True)
    proc_dir.mkdir(parents=True, exist_ok=True)

    records = build_dataset()
    quality = validate_partitions(records)
    fieldnames = list(records[0].keys())

    dataset_path = raw_dir / "dataset_vulnerabilidades.csv"
    with dataset_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        writer.writerows(records)

    manifest = {
        "seed": SEED,
        "dataset_kind": "synthetic_controlled",
        "split_policy": "Familias completas de generador/lenguaje/variante; objetivo aproximado 60/20/20 de registros por tipo; familias indivisibles",
        "dataset_sha256": hashlib.sha256(dataset_path.read_bytes()).hexdigest(),
        "generator_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "non_evaluated_reference_records": [
            {"id": r["id"], "labels": r["labels"], "cwe_id": r["cwe_id"], "split": r["split"],
             "scope": "Incluido en el dataset y en detección binaria; su categoría no forma parte de las clases del modelo"}
            for r in records if set(filter(None, r["labels"].split(";"))) - set(EVALUATED_LABELS)
        ],
        "quality": quality,
        "limitations": "Las variantes comparten conceptos; el test sintético no demuestra generalización a producción. Evaluación externa separada.",
    }
    (proc_dir / "dataset_manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    # Guardar particiones independientes (train / val / test)
    for split_name in ("train", "val", "test"):
        split_rows = [r for r in records if r["split"] == split_name]
        with (proc_dir / f"{split_name}.csv").open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames, lineterminator="\n")
            writer.writeheader()
            writer.writerows(split_rows)

    # Guardar tabla CWE-OWASP
    cwe_path = ROOT / "data" / "cwe_owasp_mapping.csv"
    with cwe_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f, fieldnames=["cwe_id", "cwe_name", "owasp_2025", "owasp_api_2023", "rationale"], lineterminator="\n"
        )
        writer.writeheader()
        writer.writerows(CWE_OWASP_MAPPING)

    # Guardar catálogo completo de las 20 categorías OWASP
    catalog_path = ROOT / "data" / "owasp_catalog.json"
    with catalog_path.open("w", encoding="utf-8") as f:
        json.dump(
            {
                "total_categories": len(ALL_CATALOG),
                "evaluated_categories": EVALUATED_LABELS,
                "non_evaluated_categories": NON_EVALUATED_LABELS,
                "catalog": ALL_CATALOG,
            },
            f,
            indent=2,
            ensure_ascii=False,
        )

    # Estadísticas rápidas
    n_total = len(records)
    n_vuln = sum(r["is_vulnerable"] for r in records)
    n_safe = n_total - n_vuln
    splits = {s: sum(1 for r in records if r["split"] == s) for s in ("train", "val", "test")}
    print(f"Dataset generado exitosamente: {dataset_path.relative_to(ROOT).as_posix()}")
    print(f"Total registros únicos: {n_total} | Vulnerables: {n_vuln} | No vulnerables: {n_safe}")
    print(f"Particiones por familia -> train: {splits['train']} ({splits['train']/n_total:.1%}), "
          f"val: {splits['val']} ({splits['val']/n_total:.1%}), test: {splits['test']} ({splits['test']/n_total:.1%})")
    print(f"Categorías evaluadas ({len(EVALUATED_LABELS)}): {EVALUATED_LABELS}")
    print(f"Categorías no evaluadas ({len(NON_EVALUATED_LABELS)}): {NON_EVALUATED_LABELS}")


if __name__ == "__main__":
    main()
