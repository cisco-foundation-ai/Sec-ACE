import json,sys
for fn in ['botsv1.jsonl','botsv2.jsonl','botsv3.jsonl']:
    print('\nFILE',fn)
    with open(fn) as f:
        for line in f:
            o=json.loads(line)
            print(o['task_id'], o['question'][:120])
