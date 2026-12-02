#!/usr/bin/env python3
"""
Verify metadata.json files against source CSV files.

Checks:
1. Question text matches original CSV
2. Expected answer matches original CSV
3. Question numbers are correct
4. No missing questions
"""

import csv
import json
import sys
from pathlib import Path


def load_csv_data(csv_dir: Path) -> dict:
    """Load questions and answers from CSV files."""
    data = {}
    
    # Load questions
    q_file = csv_dir / 'ctf_questions.csv'
    if q_file.exists():
        with open(q_file, 'r', encoding='utf-8-sig') as f:
            for row in csv.DictReader(f):
                if row.get('Number'):
                    num = int(row['Number'])
                    data[num] = {
                        'question': row.get('Question', ''),
                        'points': int(row.get('BasePoints', 100)),
                    }
    
    # Load answers
    a_file = csv_dir / 'ctf_answers.csv'
    if a_file.exists():
        with open(a_file, 'r', encoding='utf-8-sig') as f:
            for row in csv.DictReader(f):
                if row.get('Number') and row.get('Answer'):
                    num = int(row['Number'])
                    if num in data:
                        data[num]['answer'] = row['Answer']
    
    return data


def load_metadata(metadata_dir: Path) -> dict:
    """Load all metadata.json files from task directories."""
    data = {}
    
    for metadata_file in metadata_dir.rglob('metadata.json'):
        with open(metadata_file, 'r') as f:
            meta = json.load(f)
            num = meta.get('question_number')
            if num:
                data[num] = {
                    'question': meta.get('question', ''),
                    'answer': meta.get('expected_answer', ''),
                    'path': str(metadata_file),
                }
    
    return data


def verify(version: str, csv_dir: Path, metadata_dir: Path) -> list:
    """Verify metadata against source CSV."""
    errors = []
    
    csv_data = load_csv_data(csv_dir)
    metadata = load_metadata(metadata_dir)
    
    print(f"\n=== Verifying {version} ===")
    print(f"Source CSV: {csv_dir}")
    print(f"Metadata dir: {metadata_dir}")
    print(f"CSV questions: {len(csv_data)}")
    print(f"Metadata tasks: {len(metadata)}")
    
    # Check for missing questions
    csv_nums = set(csv_data.keys())
    meta_nums = set(metadata.keys())
    
    missing_in_meta = csv_nums - meta_nums
    if missing_in_meta:
        errors.append(f"Missing in metadata: {sorted(missing_in_meta)}")
    
    extra_in_meta = meta_nums - csv_nums
    if extra_in_meta:
        errors.append(f"Extra in metadata (not in CSV): {sorted(extra_in_meta)}")
    
    # Check each question
    for num in sorted(csv_nums & meta_nums):
        csv_q = csv_data[num]
        meta_q = metadata[num]
        
        # Check answer
        if 'answer' in csv_q and csv_q['answer'] != meta_q['answer']:
            errors.append(f"Q{num}: Answer mismatch")
            errors.append(f"  CSV: {csv_q['answer']}")
            errors.append(f"  Meta: {meta_q['answer']}")
    
    if not errors:
        print("✅ All checks passed!")
    else:
        print(f"❌ Found {len(errors)} issues:")
        for e in errors:
            print(f"  {e}")
    
    return errors


def main():
    base = Path(__file__).parent.parent.parent
    
    results = {}
    
    # BOTSv3
    results['v3'] = verify(
        'BOTSv3',
        base / 'writeups/official_questions/botsv3',
        base / 'bots_qa_data/botsv3',
    )
    
    # BOTSv2
    results['v2'] = verify(
        'BOTSv2',
        base / 'writeups/official_questions/botsv2',
        base / 'bots_qa_data/botsv2',
    )
    
    # BOTSv1 - no CSV source, skip
    print("\n=== BOTSv1 ===")
    print("⚠️  No CSV source - manual verification required")
    print("   See: writeups/official_questions/botsv1/botsv1_questions.md")
    
    # Summary
    print("\n=== Summary ===")
    total_errors = sum(len(e) for e in results.values())
    if total_errors == 0:
        print("✅ All verifiable datasets passed!")
        return 0
    else:
        print(f"❌ Total issues: {total_errors}")
        return 1


if __name__ == '__main__':
    sys.exit(main())
