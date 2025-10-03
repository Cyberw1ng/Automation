#!/usr/bin/env python3
"""
Security Attack Analyzer - Complete Analysis
Generates technical details, simulation steps, and single well-defined detection rules.
"""

import os
import sys
import json
import argparse
import requests
from typing import List, Dict
import time
import re

class SecurityAttackAnalyzer:
    def __init__(self, api_key: str):
        self.api_key = api_key
        self.base_url = "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent"
        
    def extract_content_from_url(self, url: str) -> str:
        """Extract text content from URL"""
        try:
            headers = {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
            }
            response = requests.get(url, headers=headers, timeout=30)
            response.raise_for_status()
            
            text = response.text
            clean_text = re.sub(r'<[^>]+>', ' ', text)
            clean_text = re.sub(r'\s+', ' ', clean_text).strip()
            
            return clean_text[:8000]
            
        except Exception as e:
            return f"Content from {url}"

    def call_gemini_api(self, prompt: str) -> str:
        """Call Gemini API"""
        try:
            url = self.base_url
            payload = {
                "contents": [
                    {
                        "parts": [
                            {
                                "text": prompt
                            }
                        ]
                    }
                ]
            }
            
            headers = {
                'Content-Type': 'application/json',
                'X-goog-api-key': self.api_key
            }
            
            response = requests.post(url, json=payload, headers=headers, timeout=60)
            response.raise_for_status()
            
            result = response.json()
            
            if 'candidates' in result and len(result['candidates']) > 0:
                candidate = result['candidates'][0]
                if 'content' in candidate and 'parts' in candidate['content']:
                    if len(candidate['content']['parts']) > 0:
                        return candidate['content']['parts'][0]['text']
            
            return str(result)
            
        except Exception as e:
            return f"API Error: {str(e)}"

    def analyze_attack(self, url: str) -> Dict:
        """Complete attack analysis with single well-defined detection rules"""
        print(f"📡 Extracting content from: {url}")
        url_content = self.extract_content_from_url(url)
        
        print("🤖 Analyzing attack...")
        
        prompt = f"""
        COMPLETE SECURITY ATTACK ANALYSIS

        URL: {url}
        CONTENT: {url_content[:6000]}

        Provide a comprehensive security analysis with this exact structure:

        TECHNICAL_DETAILS_START
        - Attack Name: [Name]
        - Technique ID: [MITRE ID if available]
        - Attack Vector: [Initial access method]
        - Methodology: [How the attack works]
        - Vulnerabilities Exploited: [CVEs or weaknesses]
        - Impact Scope: [What is affected]
        - Key IOCs: [Indicators of Compromise]
        TECHNICAL_DETAILS_END

        SIMULATION_STEPS_START
        1. [Step 1 - Setup and prerequisites]
        2. [Step 2 - Initial access/execution]
        3. [Step 3 - Main attack execution]
        4. [Step 4 - Post-exploitation]
        5. [Step 5 - Cleanup and detection testing]
        SIMULATION_STEPS_END

        MDE_DETECTION_START
        // Primary KQL Query for {url}
        DeviceProcessEvents
        | where ProcessVersionInfoOriginalFileName =~ "specific_malicious.exe"
        | where ProcessCommandLine contains "suspicious_argument"
        | where InitiatingProcessFileName !~ "legitimate_tool.exe"
        MDE_DETECTION_END

        CROWDSTRIKE_IOA_START
        "RuleType:ProcessCreation
        ImageFilename:.*\\\\malicious\\.exe
        CommandLine:.*-suspicious.*
        ParentImageFilename:.*\\\\explorer.exe"
        CROWDSTRIKE_IOA_END

        IMPORTANT: Provide ONLY ONE well-defined rule for each:
        - ONE MDE KQL query that captures the core behavior
        - ONE CrowdStrike IOA rule that detects the key attack pattern

        Make the rules specific, actionable, and focused on the main attack technique.
        Use proper regex patterns for CrowdStrike and practical KQL for MDE.
        """
        
        analysis = self.call_gemini_api(prompt)
        return self.parse_complete_analysis(analysis, url)

    def parse_complete_analysis(self, analysis_text: str, url: str) -> Dict:
        """Parse all sections of the analysis"""
        sections = {
            'technical_details': 'No technical details available',
            'simulation_steps': 'No simulation steps available',
            'mde_detection': 'No MDE detection available',
            'crowdstrike_ioa': 'No CrowdStrike IOA available',
            'url': url
        }
        
        if analysis_text.startswith(('HTTP Error', 'API Error')):
            sections['error'] = analysis_text
            return sections
        
        # Extract Technical Details
        tech_match = re.search(r'TECHNICAL_DETAILS_START(.*?)TECHNICAL_DETAILS_END', analysis_text, re.DOTALL)
        if tech_match:
            sections['technical_details'] = tech_match.group(1).strip()
        
        # Extract Simulation Steps
        sim_match = re.search(r'SIMULATION_STEPS_START(.*?)SIMULATION_STEPS_END', analysis_text, re.DOTALL)
        if sim_match:
            sections['simulation_steps'] = sim_match.group(1).strip()
        
        # Extract MDE Detection (take only the first query)
        mde_match = re.search(r'MDE_DETECTION_START(.*?)MDE_DETECTION_END', analysis_text, re.DOTALL)
        if mde_match:
            mde_content = mde_match.group(1).strip()
            # Extract the first KQL query (skip comments)
            lines = mde_content.split('\n')
            kql_lines = []
            for line in lines:
                line = line.strip()
                if line and not line.startswith('//'):
                    kql_lines.append(line)
                    # Stop after we get one complete query
                    if line.strip().endswith(';') or '| project' in line or len(kql_lines) > 5:
                        break
            if kql_lines:
                sections['mde_detection'] = '\n'.join(kql_lines)
        
        # Extract CrowdStrike IOA (take only the first rule)
        cs_match = re.search(r'CROWDSTRIKE_IOA_START(.*?)CROWDSTRIKE_IOA_END', analysis_text, re.DOTALL)
        if cs_match:
            cs_content = cs_match.group(1).strip()
            # Extract the first rule
            rule_match = re.search(r'"(RuleType:[^"]*)"', cs_content)
            if rule_match:
                sections['crowdstrike_ioa'] = rule_match.group(1)
        
        return sections

    def process_urls_from_file(self, file_path: str) -> List[Dict]:
        """Process multiple URLs from file"""
        results = []
        
        try:
            with open(file_path, 'r', encoding='utf-8') as file:
                urls = [line.strip() for line in file if line.strip() and not line.startswith('#')]
            
            print(f"📁 Found {len(urls)} URLs to process...")
            
            for i, url in enumerate(urls, 1):
                print(f"\n🔄 Processing URL {i}/{len(urls)}: {url}")
                result = self.analyze_attack(url)
                results.append(result)
                
                time.sleep(1)
                
        except Exception as e:
            print(f"❌ Error processing file: {e}")
            
        return results

def print_complete_analysis(results: Dict or List[Dict], single_url: bool = True):
    """Print complete analysis in clean format"""
    if single_url:
        results = [results]
    
    for i, result in enumerate(results):
        print("\n" + "═" * 80)
        print(f" 🛡️  COMPLETE SECURITY ANALYSIS".center(80))
        print(f" 🔗 {result.get('url', 'Unknown URL')}".center(80))
        print("═" * 80)
        
        if 'error' in result:
            print(f"❌ ERROR: {result['error']}")
            continue
        
        # Technical Details
        print("\n" + "━" * 80)
        print(" 🔍 TECHNICAL DETAILS")
        print("━" * 80)
        tech_details = result.get('technical_details', '')
        if tech_details and not tech_details.startswith('No '):
            lines = tech_details.split('\n')
            for line in lines:
                line = line.strip()
                if line:
                    if line.startswith('-'):
                        print(f"   {line}")
                    else:
                        print(f"   {line}")
        else:
            print("   No technical details available")
        
        # Simulation Steps
        print("\n" + "━" * 80)
        print(" ⚡ ATTACK SIMULATION STEPS")
        print("━" * 80)
        sim_steps = result.get('simulation_steps', '')
        if sim_steps and not sim_steps.startswith('No '):
            lines = sim_steps.split('\n')
            for line in lines:
                line = line.strip()
                if line:
                    if re.match(r'^\d+\.', line):
                        print(f"   {line}")
                    else:
                        print(f"     {line}")
        else:
            print("   No simulation steps available")
        
        # MDE Detection - Single Rule
        print("\n" + "━" * 80)
        print(" 🛡️  MICROSOFT DEFENDER FOR ENDPOINT DETECTION")
        print("━" * 80)
        mde_detection = result.get('mde_detection', '')
        if mde_detection and not mde_detection.startswith('No '):
            print("   Primary KQL Query:")
            print("-" * 40)
            lines = mde_detection.split('\n')
            for line in lines:
                line = line.strip()
                if line:
                    print(f"   {line}")
        else:
            print("   No MDE detection rule available")
        
        # CrowdStrike IOA - Single Rule
        print("\n" + "━" * 80)
        print(" 🦅 CROWDSTRIKE IOA DETECTION RULE")
        print("━" * 80)
        crowdstrike_ioa = result.get('crowdstrike_ioa', '')
        if crowdstrike_ioa and not crowdstrike_ioa.startswith('No '):
            print("   Primary IOA Rule:")
            print("-" * 40)
            # Format the rule for better readability
            rule_lines = crowdstrike_ioa.split('\n')
            for rule_line in rule_lines:
                if rule_line.strip():
                    print(f"   {rule_line.strip()}")
        else:
            print("   No CrowdStrike IOA rule available")
        
        print("\n" + "═" * 80)
        print(f" ✅ Analysis Complete - {i+1}/{len(results)}".center(80))
        print("═" * 80)

def save_complete_analysis(results: Dict or List[Dict], output_file: str):
    """Save complete analysis to file"""
    try:
        with open(output_file, 'w', encoding='utf-8') as file:
            if isinstance(results, list):
                for i, result in enumerate(results):
                    file.write("=" * 80 + "\n")
                    file.write(f"COMPLETE SECURITY ANALYSIS - {i+1}\n")
                    file.write(f"URL: {result.get('url', 'Unknown')}\n")
                    file.write("=" * 80 + "\n\n")
                    
                    if 'error' in result:
                        file.write(f"ERROR: {result['error']}\n\n")
                        continue
                    
                    # Technical Details
                    file.write("TECHNICAL DETAILS:\n")
                    file.write("-" * 50 + "\n")
                    file.write(result.get('technical_details', 'No technical details') + "\n\n")
                    
                    # Simulation Steps
                    file.write("ATTACK SIMULATION STEPS:\n")
                    file.write("-" * 50 + "\n")
                    file.write(result.get('simulation_steps', 'No simulation steps') + "\n\n")
                    
                    # MDE Detection
                    file.write("MICROSOFT DEFENDER FOR ENDPOINT DETECTION:\n")
                    file.write("-" * 50 + "\n")
                    file.write("Primary KQL Query:\n")
                    file.write(result.get('mde_detection', 'No MDE detection') + "\n\n")
                    
                    # CrowdStrike IOA
                    file.write("CROWDSTRIKE IOA DETECTION RULE:\n")
                    file.write("-" * 50 + "\n")
                    file.write(result.get('crowdstrike_ioa', 'No CrowdStrike IOA') + "\n\n")
                    
                    file.write("=" * 80 + "\n\n")
            else:
                # Single result
                file.write("=" * 80 + "\n")
                file.write("COMPLETE SECURITY ANALYSIS\n")
                file.write(f"URL: {results.get('url', 'Unknown')}\n")
                file.write("=" * 80 + "\n\n")
                
                if 'error' in results:
                    file.write(f"ERROR: {results['error']}\n")
                else:
                    file.write("TECHNICAL DETAILS:\n")
                    file.write("-" * 50 + "\n")
                    file.write(results.get('technical_details', 'No technical details') + "\n\n")
                    
                    file.write("ATTACK SIMULATION STEPS:\n")
                    file.write("-" * 50 + "\n")
                    file.write(results.get('simulation_steps', 'No simulation steps') + "\n\n")
                    
                    file.write("MICROSOFT DEFENDER FOR ENDPOINT DETECTION:\n")
                    file.write("-" * 50 + "\n")
                    file.write("Primary KQL Query:\n")
                    file.write(results.get('mde_detection', 'No MDE detection') + "\n\n")
                    
                    file.write("CROWDSTRIKE IOA DETECTION RULE:\n")
                    file.write("-" * 50 + "\n")
                    file.write(results.get('crowdstrike_ioa', 'No CrowdStrike IOA') + "\n\n")
        
        print(f"💾 Complete analysis saved to: {output_file}")
        
    except Exception as e:
        print(f"❌ Error saving analysis: {e}")

def main():
    banner = """
    🛡️  COMPLETE SECURITY ATTACK ANALYZER
    🔗 URL Analysis | ⚡ Simulation | 🛡️ MDE | 🦅 CrowdStrike
    """
    
    print(banner)
    
    parser = argparse.ArgumentParser(description='Complete security attack analysis with single detection rules')
    parser.add_argument('--url', type=str, help='Single URL to analyze')
    parser.add_argument('--file', type=str, help='Text file containing URLs (one per line)')
    parser.add_argument('--output', type=str, help='Output file to save analysis')
    parser.add_argument('--api-key', type=str, help='Gemini API key (or set GEMINI_API_KEY environment variable)')
    
    args = parser.parse_args()
    
    api_key = args.api_key or os.getenv('GEMINI_API_KEY')
    if not api_key:
        print("❌ Error: Gemini API key is required")
        sys.exit(1)
    
    if not args.url and not args.file:
        print("❌ Error: Provide --url or --file")
        parser.print_help()
        sys.exit(1)
    
    analyzer = SecurityAttackAnalyzer(api_key)
    results = []
    
    try:
        if args.url:
            print(f"🎯 Analyzing: {args.url}")
            results = analyzer.analyze_attack(args.url)
        else:
            print(f"📁 Processing file: {args.file}")
            results = analyzer.process_urls_from_file(args.file)
        
        print_complete_analysis(results, single_url=bool(args.url))
        
        if args.output:
            save_complete_analysis(results, args.output)
            
    except KeyboardInterrupt:
        print("\n🛑 Interrupted")
    except Exception as e:
        print(f"❌ Error: {e}")

if __name__ == "__main__":
    main()