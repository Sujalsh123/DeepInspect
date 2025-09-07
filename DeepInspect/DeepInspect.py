import os
import re
import hashlib
import argparse
import requests
import magic
import json
import yara
import pefile
import string
import math
import zipfile
import PyPDF2
import csv
from PIL import Image
from PIL.ExifTags import TAGS
from urllib.parse import urlparse
import io
import struct
import binascii
from datetime import datetime
from colorama import init, Fore, Back, Style
import time
import sys
import traceback
from typing import Dict, List, Union, Any
from tabulate import tabulate
from sqlalchemy.orm import sessionmaker
from models import engine, Scan

# Initialize colorama
init(autoreset=True)

# Create database session
Session = sessionmaker(bind=engine)

# Custom Exceptions
class DeepInspectError(Exception):
    """Base exception for DeepInspect errors"""
    pass

class FileAccessError(DeepInspectError):
    """Raised when there are issues accessing a file"""
    pass

class APIError(DeepInspectError):
    """Raised when there are issues with external APIs"""
    pass

class AnalysisError(DeepInspectError):
    """Raised when there are issues during analysis"""
    pass

# VirusTotal API Key (Replace with your own key)
VIRUSTOTAL_API_KEY = "92621eca7b5724f5b31d0a6824c03b9bd82836c163204cfd465d87dc4e370c27"

def validate_api_keys():
    """Validate that API keys are set"""
    if VIRUSTOTAL_API_KEY == "YOUR_API_KEY":
        raise APIError("VirusTotal API key not set. Please update VIRUSTOTAL_API_KEY in the code.")

def validate_file(file_path: str) -> None:
    """Validate file existence and permissions"""
    if not os.path.exists(file_path):
        raise FileAccessError(f"File not found: {file_path}")
    if not os.path.isfile(file_path):
        raise FileAccessError(f"Path is not a file: {file_path}")
    if not os.access(file_path, os.R_OK):
        raise FileAccessError(f"File is not readable: {file_path}")
    if os.path.getsize(file_path) == 0:
        raise FileAccessError(f"File is empty: {file_path}")

def print_error_details(error: Exception, context: str = "") -> None:
    """Print detailed error information"""
    print_status(f"Error occurred during {context}:", "error")
    print_status(f"Error type: {type(error).__name__}", "error")
    print_status(f"Error message: {str(error)}", "error")
    if isinstance(error, (FileAccessError, APIError, AnalysisError)):
        print_status("Stack trace:", "error")
        traceback.print_exc()

# ASCII Art for DeepInspect
def print_banner():
    banner = f"""{Fore.CYAN}
    ______               _____                          _   
    |  _  \             |_   _|                        | |  
    | | | |___  ___ _ __  | | _ __  ___ _ __   ___  ___| |_ 
    | | | / _ \/ _ \ '_ \ | || '_ \/ __| '_ \ / _ \/ __| __|
    | |/ /  __/  __/ |_) || || | | \__ \ |_) |  __/ (__| |_ 
    |___/ \___|\___| .__/\___/_| |_|___/ .__/ \___|\___|\__|
                    | |                 | |                  
                    |_|                 |_|                  
    {Style.RESET_ALL}"""
    print(banner)

def print_status(message, status_type="info"):
    """Print status messages with appropriate colors"""
    timestamp = time.strftime("%H:%M:%S")
    if status_type == "info":
        print(f"{Fore.CYAN}[{timestamp}] ℹ️  {message}{Style.RESET_ALL}")
    elif status_type == "success":
        print(f"{Fore.GREEN}[{timestamp}] ✅ {message}{Style.RESET_ALL}")
    elif status_type == "warning":
        print(f"{Fore.YELLOW}[{timestamp}] ⚠️  {message}{Style.RESET_ALL}")
    elif status_type == "error":
        print(f"{Fore.RED}[{timestamp}] ❌ {message}{Style.RESET_ALL}")

def print_progress_bar(current, total, prefix='', suffix='', length=50, fill='█'):
    """Print a progress bar"""
    percent = current / float(total)
    filled_length = int(length * current // total)
    bar = fill * filled_length + '-' * (length - filled_length)
    print(f'\r{prefix} |{bar}| {percent:.1%} {suffix}', end='\r')
    if current == total:
        print()

# Enhanced YARA Rules
YARA_RULES = {
    "suspicious_strings": r"""
    rule SuspiciousStrings {
        strings:
            $cmd = "cmd.exe" nocase
            $powershell = "powershell.exe" nocase
            $wscript = "wscript.shell" nocase
            $shell = "shell.application" nocase
            $regsvr = "regsvr32.exe" nocase
            $certutil = "certutil.exe" nocase
            $bitsadmin = "bitsadmin.exe" nocase
        condition: any of them
    }
    """,
    "obfuscation": r"""
    rule Obfuscation {
        strings:
            $base64 = /[A-Za-z0-9+/=]{40,}/ nocase
            $hex = /\\x[0-9a-fA-F]{2}/ nocase
            $rot13 = /[a-zA-Z]{4,}/ nocase
        condition: any of them
    }
    """,
    "malware_families": r"""
    rule CommonMalwareFamilies {
        strings:
            $ransomware = /encrypt|decrypt|ransom/i
            $trojan = /backdoor|remote|shell/i
            $keylogger = /keylog|keystroke|keyboard/i
        condition: any of them
    }
    """
}

# Function to compute file hashes
def compute_hashes(file_path: str) -> Dict[str, str]:
    hashes = {"MD5": hashlib.md5(), "SHA1": hashlib.sha1(), "SHA256": hashlib.sha256()}
    try:
        with open(file_path, "rb") as f:
            while chunk := f.read(4096):
                for h in hashes.values():
                    h.update(chunk)
        return {k: v.hexdigest() for k, v in hashes.items()}
    except Exception as e:
        raise AnalysisError(f"Failed to compute file hashes: {str(e)}")

# Function to get file type using magic
def get_file_type(file_path: str) -> str:
    try:
        return magic.from_file(file_path)
    except Exception as e:
        raise AnalysisError(f"Failed to determine file type: {str(e)}")

# Function to extract IP addresses from a file
def extract_ips(file_path: str) -> List[str]:
    try:
        with open(file_path, "r", errors="ignore") as f:
            content = f.read()
        return re.findall(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b", content)
    except Exception as e:
        raise AnalysisError(f"Failed to extract IP addresses: {str(e)}")

# Function to extract URLs from a file
def extract_urls(file_path: str) -> List[str]:
    try:
        with open(file_path, "r", errors="ignore") as f:
            content = f.read()
        return re.findall(r"https?://[\w./?=&-]+", content)
    except Exception as e:
        raise AnalysisError(f"Failed to extract URLs: {str(e)}")

# Function to extract strings from a file
def extract_strings(file_path: str) -> List[str]:
    try:
        with open(file_path, "rb") as f:
            content = f.read()
        return [s for s in content.decode(errors='ignore').split() if len(s) > 4]
    except Exception as e:
        raise AnalysisError(f"Failed to extract strings: {str(e)}")

# Function to calculate entropy
def calculate_entropy(file_path: str) -> float:
    try:
        with open(file_path, "rb") as f:
            data = f.read()
        if not data:
            return 0.0
        entropy = -sum((data.count(byte) / len(data)) * math.log2(data.count(byte) / len(data)) for byte in set(data))
        return entropy
    except Exception as e:
        raise AnalysisError(f"Failed to calculate entropy: {str(e)}")

# Function to analyze PE files
def analyze_pe(file_path: str) -> Dict[str, Any]:
    try:
        pe = pefile.PE(file_path)
        return {
            "Imported DLLs": [entry.dll.decode() for entry in pe.DIRECTORY_ENTRY_IMPORT],
            "Sections": [{"Name": sec.Name.decode().strip(), "Entropy": sec.get_entropy()} for sec in pe.sections]
        }
    except Exception as e:
        raise AnalysisError(f"Failed to analyze PE file: {str(e)}")

# Function to check VirusTotal for a file hash
def check_virustotal(file_hash: str) -> Dict[str, Any]:
    try:
        url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
        headers = {"x-apikey": VIRUSTOTAL_API_KEY}
        response = requests.get(url, headers=headers)
        
        if response.status_code == 200:
            return response.json()
        elif response.status_code == 404:
            return {
                "status": "not_found",
                "message": "File not found in VirusTotal database. This is normal for new or unique files.",
                "scan_available": False
            }
        elif response.status_code == 401:
            raise APIError("Invalid VirusTotal API key")
        elif response.status_code == 429:
            raise APIError("VirusTotal API rate limit exceeded")
        else:
            raise APIError(f"VirusTotal API error: {response.status_code}")
    except requests.exceptions.RequestException as e:
        raise APIError(f"Failed to connect to VirusTotal: {str(e)}")

# Function to upload file to VirusTotal
def upload_to_virustotal(file_path: str) -> Dict[str, Any]:
    try:
        url = "https://www.virustotal.com/vtapi/v2/file/scan"
        params = {"apikey": VIRUSTOTAL_API_KEY}
        
        with open(file_path, "rb") as f:
            files = {"file": f}
            response = requests.post(url, files=files, params=params)
            
        if response.status_code == 200:
            return response.json()
        elif response.status_code == 401:
            raise APIError("Invalid VirusTotal API key")
        elif response.status_code == 429:
            raise APIError("VirusTotal API rate limit exceeded")
        else:
            raise APIError(f"Failed to upload file to VirusTotal: {response.status_code}")
    except requests.exceptions.RequestException as e:
        raise APIError(f"Failed to connect to VirusTotal: {str(e)}")

# Function to scan with YARA
def scan_with_yara(file_path: str) -> List[str]:
    try:
        yara_rule = yara.compile(source=YARA_RULES["suspicious_strings"])
        matches = yara_rule.match(file_path)
        return [match.rule for match in matches]
    except Exception as e:
        raise AnalysisError(f"Failed to scan with YARA rules: {str(e)}")

# Function to extract embedded files from ZIP archives
def extract_embedded_files(file_path: str) -> List[Dict[str, Any]]:
    try:
        if file_path.endswith('.zip'):
            embedded_files = []
            with zipfile.ZipFile(file_path, 'r') as zip_ref:
                for file_info in zip_ref.filelist:
                    embedded_files.append({
                        'name': file_info.filename,
                        'size': file_info.file_size,
                        'compressed_size': file_info.compress_size
                    })
            return embedded_files
        return []
    except zipfile.BadZipFile:
        raise AnalysisError("Invalid or corrupted ZIP file")
    except Exception as e:
        raise AnalysisError(f"Failed to extract embedded files: {str(e)}")

# Function to extract metadata from various file types
def extract_metadata(file_path: str) -> Dict[str, Any]:
    metadata = {}
    try:
        if file_path.lower().endswith(('.jpg', '.jpeg', '.png', '.gif')):
            with Image.open(file_path) as img:
                exif = img._getexif()
                if exif:
                    for tag_id in exif:
                        tag = TAGS.get(tag_id, tag_id)
                        data = exif.get(tag_id)
                        metadata[tag] = str(data)
        
        elif file_path.lower().endswith('.pdf'):
            with open(file_path, 'rb') as file:
                pdf_reader = PyPDF2.PdfReader(file)
                metadata = pdf_reader.metadata
                
        return metadata
    except Exception as e:
        raise AnalysisError(f"Failed to extract metadata: {str(e)}")

# Function to check URL reputation using VirusTotal
def check_url_reputation(url: str) -> Dict[str, Any]:
    try:
        # First, submit the URL for scanning
        scan_url = "https://www.virustotal.com/vtapi/v2/url/scan"
        scan_params = {"apikey": VIRUSTOTAL_API_KEY, "url": url}
        scan_response = requests.post(scan_url, data=scan_params)
        
        if scan_response.status_code == 200:
            scan_result = scan_response.json()
            resource = scan_result.get('resource')
            
            # Wait a moment for the scan to complete
            time.sleep(1)
            
            # Get the scan results
            report_url = "https://www.virustotal.com/vtapi/v2/url/report"
            report_params = {"apikey": VIRUSTOTAL_API_KEY, "resource": resource}
            report_response = requests.get(report_url, params=report_params)
            
            if report_response.status_code == 200:
                return report_response.json()
            elif report_response.status_code == 401:
                raise APIError("Invalid VirusTotal API key")
            elif report_response.status_code == 429:
                raise APIError("VirusTotal API rate limit exceeded")
            else:
                raise APIError(f"VirusTotal API error: {report_response.status_code}")
        else:
            raise APIError(f"Failed to submit URL for scanning: {scan_response.status_code}")
            
    except requests.exceptions.RequestException as e:
        raise APIError(f"Failed to connect to VirusTotal: {str(e)}")

# Function to perform heuristic analysis
def perform_heuristic_analysis(file_path: str) -> Dict[str, Any]:
    heuristics = {
        "high_entropy": False,
        "suspicious_imports": [],
        "obfuscation_techniques": [],
        "suspicious_patterns": []
    }
    
    try:
        # Check for high entropy
        entropy = calculate_entropy(file_path)
        if entropy > 7.0:  # High entropy threshold
            heuristics["high_entropy"] = True
            
        # Check for suspicious patterns
        with open(file_path, 'rb') as f:
            content = f.read()
            
        # Check for common obfuscation techniques
        if b'base64' in content.lower():
            heuristics["obfuscation_techniques"].append("Base64 encoding detected")
        if b'\\x' in content:
            heuristics["obfuscation_techniques"].append("Hex encoding detected")
            
        # Check for suspicious patterns
        suspicious_patterns = [
            rb'CreateRemoteThread',
            rb'VirtualAlloc',
            rb'WriteProcessMemory',
            rb'ShellExecute',
            rb'WinExec'
        ]
        
        for pattern in suspicious_patterns:
            if pattern in content:
                heuristics["suspicious_patterns"].append(pattern.decode())
                
    except Exception as e:
        raise AnalysisError(f"Failed to perform heuristic analysis: {str(e)}")
        
    return heuristics

# Function to save report in multiple formats
def save_report(report: Dict[str, Any], output_dir: str) -> tuple[str, str]:
    try:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        base_filename = f"deepinspect_report_{timestamp}"
        
        print_status("Saving report in JSON format...", "info")
        json_path = os.path.join(output_dir, f"{base_filename}.json")
        with open(json_path, 'w') as f:
            json.dump(report, f, indent=4)
        
        print_status("Saving report in CSV format...", "info")
        csv_path = os.path.join(output_dir, f"{base_filename}.csv")
        with open(csv_path, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['Category', 'Details'])
            for key, value in report.items():
                if isinstance(value, (dict, list)):
                    writer.writerow([key, json.dumps(value)])
                else:
                    writer.writerow([key, str(value)])
        
        print_status(f"Reports saved successfully!", "success")
        return json_path, csv_path
    except Exception as e:
        raise AnalysisError(f"Failed to save report: {str(e)}")

# Enhanced generate_report function
def generate_report(file_path: str) -> Dict[str, Any]:
    try:
        print_status(f"Starting analysis of: {file_path}", "info")
        
        # Validate file before analysis
        validate_file(file_path)
        
        report = {"File": file_path}
        
        print_status("Computing file hashes...", "info")
        report["Hashes"] = compute_hashes(file_path)
        
        print_status("Determining file type...", "info")
        report["File Type"] = get_file_type(file_path)
        
        print_status("Extracting IP addresses...", "info")
        report["Extracted IPs"] = extract_ips(file_path)
        
        print_status("Extracting URLs...", "info")
        report["Extracted URLs"] = extract_urls(file_path)
        
        print_status("Extracting strings...", "info")
        report["Extracted Strings"] = extract_strings(file_path)
        
        print_status("Calculating entropy...", "info")
        report["Entropy"] = calculate_entropy(file_path)
        
        if file_path.endswith(".exe"):
            print_status("Analyzing PE file...", "info")
            report["PE Analysis"] = analyze_pe(file_path)
        else:
            report["PE Analysis"] = "N/A"
        
        print_status("Running YARA rules...", "info")
        report["YARA Matches"] = scan_with_yara(file_path)
        
        print_status("Checking VirusTotal...", "info")
        vt_result = check_virustotal(report["Hashes"]["SHA256"])
        report["VirusTotal"] = vt_result
        
        # If file not found in VirusTotal, offer to upload it
        if vt_result.get("status") == "not_found":
            print_status("File not found in VirusTotal database.", "warning")
            user_input = input("Would you like to upload this file to VirusTotal for scanning? (y/n): ")
            if user_input.lower() == 'y':
                print_status("Uploading file to VirusTotal...", "info")
                upload_result = upload_to_virustotal(file_path)
                report["VirusTotal"]["upload_result"] = upload_result
                print_status("File uploaded successfully! Note: Results will be available in a few minutes.", "success")
        
        print_status("Extracting embedded files...", "info")
        report["Embedded Files"] = extract_embedded_files(file_path)
        
        print_status("Extracting metadata...", "info")
        report["Metadata"] = extract_metadata(file_path)
        
        print_status("Performing heuristic analysis...", "info")
        report["Heuristic Analysis"] = perform_heuristic_analysis(file_path)
        
        print_status("Checking URL reputation...", "info")
        url_reputation = {}
        for url in report["Extracted URLs"]:
            try:
                url_reputation[url] = check_url_reputation(url)
                # Add a small delay to respect rate limits
                time.sleep(1)
            except APIError as e:
                url_reputation[url] = {"error": str(e)}
        report["URL Reputation"] = url_reputation
        
        print_status("Analysis completed successfully!", "success")
        return report
    except Exception as e:
        print_error_details(e, "file analysis")
        raise

def print_report_table(report: Dict[str, Any]) -> None:
    """Print report in a tabular format"""
    print_status("\nAnalysis Results:", "info")
    
    # Basic Information
    basic_info = [
        ["File Path", report["File"]],
        ["File Type", report["File Type"]],
        ["Scan Date", datetime.now().strftime("%Y-%m-%d %H:%M:%S")],
        ["Entropy", f"{report['Entropy']:.2f}"]
    ]
    print("\n" + tabulate(basic_info, tablefmt="grid"))
    
    # Hashes
    print("\nFile Hashes:")
    hash_table = [[k, v] for k, v in report["Hashes"].items()]
    print(tabulate(hash_table, headers=["Hash Type", "Value"], tablefmt="grid"))
    
    # Extracted IPs
    if report["Extracted IPs"]:
        print("\nExtracted IP Addresses:")
        ip_table = [[ip] for ip in report["Extracted IPs"]]
        print(tabulate(ip_table, headers=["IP Address"], tablefmt="grid"))
    
    # Extracted URLs
    if report["Extracted URLs"]:
        print("\nExtracted URLs:")
        url_table = [[url] for url in report["Extracted URLs"]]
        print(tabulate(url_table, headers=["URL"], tablefmt="grid"))
    
    # YARA Matches
    if report["YARA Matches"]:
        print("\nYARA Rule Matches:")
        yara_table = [[match] for match in report["YARA Matches"]]
        print(tabulate(yara_table, headers=["Rule"], tablefmt="grid"))
    
    # Heuristic Analysis
    print("\nHeuristic Analysis:")
    heuristic_table = [
        ["High Entropy", "Yes" if report["Heuristic Analysis"]["high_entropy"] else "No"],
        ["Obfuscation Techniques", ", ".join(report["Heuristic Analysis"]["obfuscation_techniques"]) or "None"],
        ["Suspicious Patterns", ", ".join(report["Heuristic Analysis"]["suspicious_patterns"]) or "None"]
    ]
    print(tabulate(heuristic_table, tablefmt="grid"))
    
    # VirusTotal Results
    print("\nVirusTotal Results:")
    vt_result = report["VirusTotal"]
    if isinstance(vt_result, dict):
        if vt_result.get("status") == "not_found":
            print("File not found in VirusTotal database")
        else:
            # Extract relevant information from VirusTotal response
            stats = vt_result.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            total_detections = sum(stats.values())
            malicious_detections = stats.get("malicious", 0)
            suspicious_detections = stats.get("suspicious", 0)
            harmless_detections = stats.get("harmless", 0)
            undetected = stats.get("undetected", 0)
            
            vt_summary = [
                ["Total Detections", total_detections],
                ["Malicious", malicious_detections],
                ["Suspicious", suspicious_detections],
                ["Harmless", harmless_detections],
                ["Undetected", undetected]
            ]
            print(tabulate(vt_summary, tablefmt="grid"))
            
            # Show top 3 antivirus results
            print("\nTop Antivirus Results:")
            av_results = vt_result.get("data", {}).get("attributes", {}).get("last_analysis_results", {})
            top_results = []
            for av, result in av_results.items():
                if result.get("category") == "malicious":
                    top_results.append([av, result.get("result", "N/A")])
                if len(top_results) >= 3:
                    break
            if top_results:
                print(tabulate(top_results, headers=["Antivirus", "Detection"], tablefmt="grid"))
    
    # URL Reputation
    if report["URL Reputation"]:
        print("\nURL Reputation:")
        url_rep_table = []
        for url, rep in report["URL Reputation"].items():
            if isinstance(rep, dict):
                # Extract relevant information
                positives = rep.get('positives', 0)
                total = rep.get('total', 0)
                scan_date = rep.get('scan_date', 'N/A')
                permalink = rep.get('permalink', 'N/A')
                
                # Get detection results from scans
                detections = []
                if 'scans' in rep:
                    for scanner, result in rep['scans'].items():
                        if result.get('detected', False):
                            detections.append(f"{scanner}: {result.get('result', 'malicious')}")
                
                # Format the reputation summary
                summary = f"Positives: {positives}/{total}\n"
                summary += f"Scan Date: {scan_date}\n"
                if detections:
                    summary += "Detections:\n" + "\n".join(f"- {d}" for d in detections[:3])  # Show top 3 detections
                    if len(detections) > 3:
                        summary += f"\n... and {len(detections) - 3} more"
                else:
                    summary += "No detections found"
                
                url_rep_table.append([url, summary])
            else:
                url_rep_table.append([url, str(rep)])
        
        print(tabulate(url_rep_table, headers=["URL", "Reputation Summary"], tablefmt="grid"))

def save_to_database(report: Dict[str, Any]) -> None:
    """Save scan results to database"""
    try:
        session = Session()
        scan = Scan(
            file_path=report["File"],
            file_type=report["File Type"],
            hashes=report["Hashes"],
            entropy=report["Entropy"],
            extracted_ips=report["Extracted IPs"],
            extracted_urls=report["Extracted URLs"],
            yara_matches=report["YARA Matches"],
            virus_total_result=report["VirusTotal"],
            heuristic_analysis=report["Heuristic Analysis"],
            url_reputation=report["URL Reputation"],
            file_metadata=report["Metadata"]
        )
        session.add(scan)
        session.commit()
        print_status("Scan results saved to database", "success")
    except Exception as e:
        print_status(f"Failed to save to database: {str(e)}", "error")
    finally:
        session.close()

def get_scan_history(limit: int = None) -> List[Dict[str, Any]]:
    """Retrieve scan history from database"""
    try:
        session = Session()
        query = session.query(Scan).order_by(Scan.scan_date.desc())
        if limit:
            query = query.limit(limit)
        scans = query.all()
        return [scan.to_dict() for scan in scans]
    except Exception as e:
        print_status(f"Failed to retrieve scan history: {str(e)}", "error")
        return []
    finally:
        session.close()

def print_scan_history(limit: int = None) -> None:
    """Print scan history in tabular format"""
    history = get_scan_history(limit)
    if not history:
        print_status("No scan history found", "warning")
        return
    
    print_status("\nScan History:", "info")
    history_table = [
        [
            scan['id'],
            scan['file_path'],
            scan['file_type'],
            scan['scan_date'],
            f"{scan['entropy']:.2f}",
            len(scan['extracted_ips']),
            len(scan['extracted_urls'])
        ]
        for scan in history
    ]
    print(tabulate(
        history_table,
        headers=["ID", "File", "Type", "Date", "Entropy", "IPs", "URLs"],
        tablefmt="grid"
    ))
    
    # Print summary
    print_status(f"\nTotal scans: {len(history)}", "info")

def scan_directory(directory_path: str) -> List[Dict[str, Any]]:
    """Scan all files in a directory and its subdirectories"""
    reports = []
    try:
        # Get total number of files for progress bar
        total_files = sum([len(files) for _, _, files in os.walk(directory_path)])
        processed_files = 0
        
        print_status(f"Found {total_files} files to analyze", "info")
        
        for root, _, files in os.walk(directory_path):
            for file in files:
                try:
                    file_path = os.path.join(root, file)
                    print_status(f"Analyzing: {file_path}", "info")
                    
                    # Generate report for the file
                    report = generate_report(file_path)
                    reports.append(report)
                    
                    # Update progress
                    processed_files += 1
                    print_progress_bar(processed_files, total_files, prefix='Progress:', suffix='Complete')
                    
                except Exception as e:
                    print_error_details(e, f"file {file_path}")
                    continue
        
        print("\n")  # New line after progress bar
        return reports
        
    except Exception as e:
        print_error_details(e, "directory scanning")
        return reports

# Enhanced main function
def main():
    try:
        print_banner()
        
        # Validate API keys before starting
        validate_api_keys()
        
        parser = argparse.ArgumentParser(description="DeepInspect - Advanced Malware Analysis Tool")
        parser.add_argument("--output", "-o", help="Output directory for reports", default="reports")
        parser.add_argument("--history", "-H", action="store_true", help="Show scan history")
        parser.add_argument("--limit", "-l", type=int, help="Number of scans to show in history (default: all)")
        parser.add_argument("path", nargs="?", help="Path to the file or directory to analyze")
        args = parser.parse_args()
        
        if args.history:
            print_scan_history(args.limit)
            return
        
        if not args.path:
            parser.error("path is required unless --history is specified")
            
        if not os.path.exists(args.path):
            print_status(f"Error: Path '{args.path}' does not exist.", "error")
            return
        
        print_status(f"Starting DeepInspect analysis...", "info")
        
        # Create output directory if it doesn't exist
        try:
            os.makedirs(args.output, exist_ok=True)
            print_status(f"Output directory: {args.output}", "info")
        except Exception as e:
            print_status(f"Failed to create output directory: {str(e)}", "error")
            return
        
        if os.path.isdir(args.path):
            print_status(f"Analyzing directory: {args.path}", "info")
            reports = scan_directory(args.path)
        else:
            print_status(f"Analyzing file: {args.path}", "info")
            reports = [generate_report(args.path)]
        
        # Process reports
        for i, report in enumerate(reports):
            try:
                print_status(f"Processing report {i+1}/{len(reports)}...", "info")
                
                # Print results in tabular format
                print_report_table(report)
                
                # Save to database
                save_to_database(report)
                
                # Save to files
                json_path, csv_path = save_report(report, args.output)
                print_status(f"Report {i+1} saved as:", "success")
                print(f"{Fore.GREEN}JSON: {json_path}{Style.RESET_ALL}")
                print(f"{Fore.GREEN}CSV: {csv_path}{Style.RESET_ALL}")
            except Exception as e:
                print_error_details(e, f"report {i+1} processing")
                continue
        
        print_status("Analysis completed successfully!", "success")
        
    except KeyboardInterrupt:
        print_status("\nAnalysis interrupted by user.", "warning")
        sys.exit(1)
    except Exception as e:
        print_error_details(e, "main execution")
        sys.exit(1)

if __name__ == "__main__":
    main()
