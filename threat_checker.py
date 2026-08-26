import os
import json
import argparse
import requests
from dotenv import load_dotenv
from tabulate import tabulate

# Cargar variables de entorno desde el archivo .env
load_dotenv()

VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
ABUSE_API_KEY = os.getenv("ABUSEIPDB_API_KEY")
OTX_API_KEY = os.getenv("OTX_API_KEY")

def check_virustotal_ip(ip):
    """Consulta la reputación de una IP en VirusTotal."""
    if not VT_API_KEY:
        return "API Key No Configurada"
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {"x-apikey": VT_API_KEY}
    try:
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code == 200:
            stats = response.json()['data']['attributes']['last_analysis_stats']
            return f"Malicious: {stats['malicious']}, Suspicious: {stats['suspicious']}"
        return f"Error HTTP {response.status_code}"
    except Exception as e:
        return f"Error: {str(e)}"

def check_abuseipdb(ip):
    """Consulta el puntaje de abuso de una IP en AbuseIPDB."""
    if not ABUSE_API_KEY:
        return "API Key No Configurada"
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": ABUSE_API_KEY, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": "90"}
    try:
        response = requests.get(url, headers=headers, params=params, timeout=10)
        if response.status_code == 200:
            score = response.json()['data']['abuseConfidenceScore']
            reports = response.json()['data']['totalReports']
            return f"Abuse Score: {score}%, Total Reports: {reports}"
        return f"Error HTTP {response.status_code}"
    except Exception as e:
        return f"Error: {str(e)}"

def check_otx_ip(ip):
    """Consulta pulsos activos de una IP en AlienVault OTX."""
    if not OTX_API_KEY:
        return "API Key No Configurada"
    url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general"
    headers = {"X-OTX-API-KEY": OTX_API_KEY}
    try:
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code == 200:
            pulses = response.json().get('pulse_info', {}).get('count', 0)
            return f"Pulses Count: {pulses}"
        return f"Error HTTP {response.status_code}"
    except Exception as e:
        return f"Error: {str(e)}"

def analyze_ip(ip):
    """Ejecuta el enriquecimiento multi-fuente para una IP."""
    print(f"\n[*] Enriqueciendo IoC: {ip}...")
    vt_res = check_virustotal_ip(ip)
    abuse_res = check_abuseipdb(ip)
    otx_res = check_otx_ip(ip)

    results = [
        ["VirusTotal", vt_res],
        ["AbuseIPDB", abuse_res],
        ["AlienVault OTX", otx_res]
    ]

    print(tabulate(results, headers=["Fuente de Threat Intel", "Resultado / Reputación"], tablefmt="grid"))
    
    return {
        "ip": ip,
        "virustotal": vt_res,
        "abuseipdb": abuse_res,
        "alienvault_otx": otx_res
    }

def main():
    parser = argparse.ArgumentParser(description="Automatización de Threat Intelligence para IoCs (IPv4)")
    parser.add_argument("-i", "--ip", help="Dirección IP individual a consultar")
    parser.add_argument("-f", "--file", help="Archivo de texto con una lista de IPs (una por línea)")
    parser.add_argument("-o", "--output", help="Guardar resultados en un archivo JSON", default="results.json")
    
    args = parser.parse_args()
    output_data = []

    if args.ip:
        res = analyze_ip(args.ip)
        output_data.append(res)
    elif args.file:
        if os.path.exists(args.file):
            with open(args.file, "r") as f:
                ips = [line.strip() for line in f if line.strip()]
            for ip in ips:
                res = analyze_ip(ip)
                output_data.append(res)
        else:
            print(f"[!] Error: El archivo {args.file} no existe.")
            return
    else:
        parser.print_help()
        return

    if output_data:
        with open(args.output, "w") as f:
            json.dump(output_data, f, indent=4)
        print(f"\n[+] Resultados exportados exitosamente a '{args.output}'")

if __name__ == "__main__":
    main()
