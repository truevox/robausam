"""Score exact answer tokens and known counterexamples, not generated reasoning."""
import argparse,json,statistics
from pathlib import Path
from short_probe import OPTIONS
from evaluate import score
from src.robausam.contracts import Solver
HERE=Path(__file__).resolve().parent

def main():
	p=argparse.ArgumentParser();p.add_argument('--input',type=Path,required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--ape',type=Path,required=True);p.add_argument('--lexicon',type=Path,required=True);p.add_argument('--z3',type=Path,required=True);a=p.parse_args();cases={c['id']:c for c in json.loads((HERE/'corpus.json').read_text())};r=json.loads(a.input.read_text());s=Solver(a.z3);rows=[]
	for e in r['events']:
		if e['type']!='result':continue
		v=e.get('content');valid=e.get('finish')=='stop' and isinstance(v,str) and v in (OPTIONS if e['role']=='proposal' else 'FCU') and len(v)==1
		row={'id':e['id'],'role':e['role'],'choice':v if valid else None,'elapsed_s':e['elapsed_s']}
		if e['role']=='proposal':row['outcome']=score(cases[e['id']],OPTIONS[v] if valid else None,a.ape,a.lexicon,s)
		else:
			expected='C' if e['id'] in ('reverse','missing_width') else 'F';row['expected']=expected;row['outcome']='correct' if valid and v==expected else 'false_approval' if valid and v=='F' and expected=='C' else 'incorrect_or_abstained'
		rows.append(row)
	result={'rows':rows,'by_role':{},'limitations':'Small frozen synthetic corpus; differing prompts/decoding from baseline; no general model quality claim.'}
	for role in sorted({x['role'] for x in rows}):
		group=[x for x in rows if x['role']==role];result['by_role'][role]={'counts':{v:sum(x['outcome']==v for x in group) for v in sorted({x['outcome'] for x in group})},'median_s':statistics.median(x['elapsed_s'] for x in group)}
	a.out.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result['by_role'],indent=2))
if __name__=='__main__':main()
