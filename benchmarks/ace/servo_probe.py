"""Bounded, optional live translation probe. No credentials are persisted."""
import json, os, sys, time, urllib.request
from pathlib import Path

CASES = [
 ('negation','No guest may delete a file.'),
 ('sort','The program sorts a list.'),
 ('same_file','A user may delete a file only if the user owns that same file.'),
 ('ambiguous','The program reads a file with a key.'),
 ('temporal','The program saves the file before it sends a notification.'),
 ('exception','The program rejects invalid rows except empty rows.'),
 ('optional','The program may cache a result.'),
 ('cardinality','Each request produces exactly one response.'),
]
PROMPT = '''Translate each source into Attempto Controlled English (ACE). Preserve expressed requirements exactly: no added defaults, no omitted conditions, no silent disambiguation, no invented implementation. Mark ambiguous as AMBIGUOUS and anything you cannot faithfully represent as UNSUPPORTED; never approximate. Use explicit variables for shared objects, if ... then, digits, simple sentences. Return JSON object keyed by case ID, values are ACE text or one of those markers. No explanation.'''
if __name__ == '__main__':
 # Existing local gateway configuration, or explicit environment overrides.
 if os.environ.get('ROBAUSAM_API_BASE'):
  base=os.environ['ROBAUSAM_API_BASE']; key=os.environ.get('ROBAUSAM_API_KEY','')
 else:
  import yaml
  conf=yaml.safe_load((Path.home()/'.hermes/config.yaml').read_text())['model']
  base=conf['base_url']; key=conf.get('api_key','')
 model=os.environ.get('ROBAUSAM_MODEL','servo-qwen4')
 payload={'model':model,'temperature':0,'max_tokens':550,'messages':[{'role':'system','content':PROMPT},{'role':'user','content':json.dumps(dict(CASES))}]}
 headers={'Content-Type':'application/json'}
 if key: headers['Authorization']='Bearer '+str(key)
 start=time.monotonic()
 with urllib.request.urlopen(urllib.request.Request(base.rstrip('/')+'/chat/completions',data=json.dumps(payload).encode(),headers=headers),timeout=100) as response:
  r=json.load(response)
 c=r['choices'][0]; out={'model':model,'elapsed_seconds':round(time.monotonic()-start,2),'finish_reason':c.get('finish_reason'),'usage':r.get('usage'),'content':c['message'].get('content')}
 print(json.dumps(out,indent=2)); Path(sys.argv[1] if len(sys.argv)>1 else '/tmp/robausam-servo-result.json').write_text(json.dumps(out,indent=2)+'\n')
