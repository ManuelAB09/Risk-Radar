# Risk Radar

Herramienta en Python para analizar logs HTTP procedentes de WAF o SIEM, clasificar vectores de ataque y priorizar IPs según su nivel de riesgo real. Combina un clasificador léxico supervisado con reglas de correlación comportamental y enriquece cada evento con **OWASP Top 10:2025** y **MITRE ATT&CK**.

---

## Cómo funciona por dentro

### 1. Ingesta y normalización (`parser.py`)
Soporta distintos formatos de entrada sin necesidad de preprocesar los archivos a mano:
* **CSV estándar** (incluyendo URIs con comas sin escapar).
* **AWS WAF** (exports de peticiones muestreadas).
* **Trellix Helix** (manejo de campos multilínea, metadatos de red como `srcisp`/`srccountry`, tamaño de cuerpo `requestbodysize` y huellas TLS `ja3`/`ja4`).

Además, resuelve la IP origen real priorizando la cabecera `X-Forwarded-For` cuando existe.

### 2. Taxonomía y corpus (`config/taxonomy.json` y `corpus/attack_corpus.csv`)
* **Corpus:** Conjunto de ~1.550 muestras etiquetadas en **22 clases** que cubren tráfico legítimo (`benign`), sondeos automatizados (`scanner`), fallos de configuración (`security_misconfig`) y vectores específicos (`sql_injection_basic/advanced/timebased`, `xss_basic/advanced`, `ssrf`, `lfi`, `rce`, `ssti_basic/advanced`, `deserialization_supply_chain`, `idor_enumeration`, `credential_stuffing`, `nosql_search_injection`, `jsonp_injection`, `csv_formula_injection`, `path_bypass`, `unrestricted_upload` y `api_ws_abuse`).
* **Taxonomía:** Archivo de configuración donde se definen la severidad base de cada clase, multiplicadores por código de respuesta HTTP, umbrales de riesgo (`Very Low`, `Low`, `Medium`, `High`), User-Agents sospechosos, palabras clave de proveedores cloud/hosting y el mapeo a OWASP y MITRE.

### 3. Extracción de características y modelo (`features.py` y `model.py`)
Antes de vectorizar, cada URI pasa por una decodificación iterativa (URL y doble codificación hex) y un extractor de señales léxicas y entropía. Sobre esa representación se entrena un pipeline de `TfidfVectorizer` + `LogisticRegression`.

El modelo resultante se guarda en `models/risk_radar.joblib` junto con una firma del corpus y la taxonomía: en ejecuciones posteriores se carga directamente desde disco y solo se reentrena si modificas los datos de entrenamiento o lo pides explícitamente.

### 4. Scoring y detección comportamental (`scoring.py`)
La puntuación final (0–100) no depende solo de lo que diga el modelo sobre una URL aislada, sino del contexto de la sesión y la IP:
* **Exposición real:** Una inyección que devuelve `200 OK` puntúa mucho más alto que una bloqueada con `403` o `400` por el WAF.
* **Patrones por IP:** Detecta ráfagas de peticiones por minuto (RPM), actividad multivector y enumeración secuencial de recursos (`/users/1`, `/users/2`, `/users/3` -> `idor_enumeration`).
* **Ataques ciegos (sin payload en URL):** Identifica ráfagas de `POST` contra endpoints de login con rotación de huellas JA3/JA4 o respuestas denegadas (`credential_stuffing`), así como subidas de archivos de gran tamaño desde rangos cloud hacia rutas de upload (`unrestricted_upload`).

### 5. Reporte y mitigación (`dashboard.py` y `mitigation.py`)
Al terminar el análisis se generan automáticamente en `output/`:
* `requests_enriched.csv`: Peticiones individuales clasificadas, puntuadas y con sus señales de contexto.
* `risk_by_ip.csv`: Resumen agregado por IP origen (riesgo máximo, medio, RPM, vectores detectados y códigos HTTP).
* `report.html`: Dashboard interactivo autocontenido con estadísticas del lote, código de colores por severidad, buscador, filtros combinables, ordenación por cualquier columna y exportación a CSV.
* `blocklist.json`, `waf_rules_nginx.conf` y `waf_rules_modsec.conf`: Listados y reglas listas para aplicar bloqueo o mitigación sobre las IPs críticas.

---

## Estructura del proyecto

```text
Risk_Radar/
├── config/
│   └── taxonomy.json          # Clases, severidades, umbrales y mapeos OWASP/MITRE
├── corpus/
│   └── attack_corpus.csv      # Dataset etiquetado para entrenamiento
├── data/
│   └── sample_requests.csv    # Log de ejemplo por defecto
├── models/
│   └── risk_radar.joblib      # Modelo serializado (generado automáticamente)
├── output/                    # Resultados del análisis (CSV, JSON, reglas WAF y HTML)
├── dashboard.py               # Generador del reporte HTML interactivo
├── features.py                # Decodificación y extracción de rasgos léxicos
├── main.py                    # Punto de entrada CLI
├── mitigation.py              # Exportación de blocklists y reglas Nginx/ModSecurity
├── model.py                   # Entrenamiento, validación cruzada y caché del modelo
├── parser.py                  # Lectura y normalización de logs (CSV, AWS WAF, Helix)
├── scoring.py                 # Cálculo de riesgo, heurísticas comportamentales y agrupación por IP
└── requirements.txt           # Dependencias de Python
```

---

## Requisitos e instalación

Requiere **Python 3.10 o superior**.

```bash
git clone https://github.com/ManuelAB09/Risk_Radar.git
cd Risk_Radar
python -m venv .venv

# En Windows (PowerShell):
.venv\Scripts\Activate.ps1
# En Linux / macOS:
source .venv/bin/activate

pip install -r requirements.txt
```

Dependencias principales: `pandas`, `scikit-learn`, `joblib`, `numpy` y `tabulate`.

---

## Uso

Ejecutar el análisis con el log de muestra por defecto (entrena el modelo la primera vez y reutiliza la caché en las siguientes):

```bash
python main.py
```

Analizar un export concreto de logs (Trellix Helix, AWS WAF o CSV propio):

```bash
python main.py --input ruta/a/tus_logs.csv
```

Forzar el reentrenamiento tras añadir muestras al corpus y mostrar las métricas de validación cruzada:

```bash
python main.py --force-retrain --evaluate
```