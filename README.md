# 🐍 Automatización de Threat Intelligence con Python

<p align="left">
  <img src="https://img.shields.io/badge/Python-3.10%2B-blue?style=for-the-badge&logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/Threat%20Intel-APIs-red?style=for-the-badge" alt="Threat Intel">
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" alt="License">
</p>

## 📌 Descripción
Herramienta de automatización desarrollada en Python para el análisis y enriquecimiento acelerado de Indicadores de Compromiso (IoCs - Direcciones IPv4). El script interactúa mediante peticiones REST HTTP con las APIs públicas de **VirusTotal**, **AbuseIPDB** y **AlienVault OTX**, centralizando la reputación en una tabla consolidada en la terminal y estructurando los resultados en formato JSON para consumo por plataformas SIEM o flujos de respuesta a incidentes.

---

## 📊 Demostración de Funcionamiento

![Ejecución del análisis de IP en consola](img/01-ejecucion-analisis-ip.jpg)

---

## 🧰 Tecnologías y APIs
* **Lenguaje:** Python 3
* **APIs Integradas:**
  * VirusTotal v3 API
  * AbuseIPDB v2 API
  * AlienVault OTX API
* **Librerías:** `requests`, `python-dotenv`, `tabulate`, `argparse`, `json`

---

## 🚀 Instalación y Uso

### 1. Clonar el repositorio e instalar dependencias
git clone https://github.com/gugli-eze/threat-intel-automation.git
cd threat-intel-automation
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

### 2. Configurar variables de entorno
Copia el archivo de ejemplo y agrega tus API Keys secretas en el archivo `.env`:
cp .env.example .env

### 3. Modos de Ejecución
* **Consulta de una IP individual:**
python3 threat_checker.py -i 8.8.8.8

* **Análisis masivo desde archivo y exportación a JSON:**
python3 threat_checker.py -f lista_ips.txt -o resultado.json

---

## 🔍 Casos de Uso en el SOC
* **Triaje Rápido:** Reducción del tiempo de investigación inicial de alertas de red mediante enriquecimiento centralizado en lugar de consultas manuales web.
* **Integración:** La salida formateada en JSON permite alimentar tableros personalizados o reglas de bloqueo dinámico en Firewalls/SIEM.
* **Seguridad de Credenciales:** Manejo seguro de secretos mediante variables de entorno excluidas de Git.
