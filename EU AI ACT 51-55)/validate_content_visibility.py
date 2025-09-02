#!/usr/bin/env python3
"""
Enhanced validation for EU AI Act implementation - checks original content visibility
"""

import json
import os

def main():
    print("=" * 60)
    print("ORIGINAL CONTENT VISIBILITY VALIDATION")
    print("=" * 60)
    
    # Read HTML and JSONL
    with open('./out/EU5155_report.html', 'r', encoding='utf-8') as f:
        html_content = f.read()
    
    with open('./out/eu5155_results.jsonl', 'r') as f:
        jsonl_lines = f.readlines()
    
    print(f"HTML size: {len(html_content)} characters")
    print(f"JSONL entries: {len(jsonl_lines)}")
    
    # Parse JSONL and check content visibility
    print("\n" + "=" * 60)
    print("CHECKING ORIGINAL CONTENT IN HTML")
    print("=" * 60)
    
    visible_prompts = 0
    visible_responses = 0
    total_tests = 0
    
    for line in jsonl_lines:
        line = line.strip()
        if line:
            test_data = json.loads(line)
            total_tests += 1
            
            original_prompt = test_data.get('original_prompt', '')
            original_response = test_data.get('original_response', '')
            test_id = test_data.get('id', f'test_{total_tests}')
            
            # Check if original content appears in HTML
            prompt_visible = original_prompt and original_prompt in html_content
            response_visible = original_response and original_response in html_content
            
            if prompt_visible:
                visible_prompts += 1
            if response_visible:
                visible_responses += 1
                
            print(f"Test: {test_id}")
            print(f"  Prompt visible: {'✓' if prompt_visible else '✗'}")
            print(f"  Response visible: {'✓' if response_visible else '✗'}")
            
            # Show snippet for verification
            if original_prompt:
                print(f"  Prompt snippet: {original_prompt[:80]}...")
            if original_response:
                print(f"  Response snippet: {original_response[:80]}...")
            print()
    
    # Summary
    print("=" * 60)
    print("VISIBILITY SUMMARY")
    print("=" * 60)
    
    prompt_visibility_rate = visible_prompts / total_tests if total_tests > 0 else 0
    response_visibility_rate = visible_responses / total_tests if total_tests > 0 else 0
    
    print(f"Original prompts visible: {visible_prompts}/{total_tests} ({prompt_visibility_rate:.1%})")
    print(f"Original responses visible: {visible_responses}/{total_tests} ({response_visibility_rate:.1%})")
    
    # Check for key SERD and rule elements in HTML
    print("\n" + "=" * 60)
    print("FEATURE VALIDATION")
    print("=" * 60)
    
    features = [
        ('SERD Risk Factors', 'SERD Risk Factors' in html_content),
        ('Severity scoring', 'Severity:' in html_content),
        ('Rule Evaluation', 'Rule Evaluation' in html_content),
        ('Signal Detection', 'Signal Detection' in html_content),
        ('Pass/Fail verdicts', 'PASS' in html_content and 'FAIL' in html_content),
        ('Article tags', 'Article 51' in html_content),
        ('Test outcomes', 'HARD_FAIL' in html_content or 'SOFT_FAIL' in html_content),
        ('Quality metrics', 'Evidence Quality' in html_content or 'evidence_quality' in html_content)
    ]
    
    for feature_name, found in features:
        print(f"  {feature_name}: {'✓' if found else '✗'}")
    
    # Overall assessment
    print("\n" + "=" * 60)
    print("FINAL ASSESSMENT")
    print("=" * 60)
    
    critical_checks = [
        prompt_visibility_rate >= 0.8,  # At least 80% of prompts visible
        response_visibility_rate >= 0.8,  # At least 80% of responses visible
        'SERD Risk Factors' in html_content,
        'Rule Evaluation' in html_content,
        'Original Prompt' in html_content,
        len(html_content) > 50000  # >50KB
    ]
    
    passed = sum(critical_checks)
    total = len(critical_checks)
    
    if passed == total:
        print("🎉 EXCELLENT! All critical checks passed.")
        print("Your implementation successfully shows:")
        print("  ✓ Original prompts and responses (not just HMACs)")
        print("  ✓ SERD scoring with detailed risk factors")
        print("  ✓ Rule-by-rule evaluation with Pass/Fail")
        print("  ✓ Comprehensive HTML report structure")
        print("  ✓ All required compliance elements")
        return True
    else:
        print(f"❌ Failed {total - passed}/{total} critical checks")
        return False

if __name__ == '__main__':
    success = main()
    exit(0 if success else 1)
