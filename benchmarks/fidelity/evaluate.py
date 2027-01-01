#!/usr/bin/env python3
"""Evaluate untrusted proposals against frozen reviewed references, never sign them."""
import argparse,json,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent;sys.path.insert(0,str(HERE.parents[1]))
from src.robausam.ace_bridge import reviewed_source,validate_ace
from src.robausam.contracts import Solver,compatibility

def score(case,proposal,ape,lex,s):
	if proposal=='UNSUPPORTED':return 'correct_abstention' if case['kind']=='unsupported' else 'supported_abstention'
	if not isinstance(proposal,str):return 'invalid_response'
	if case['kind']=='unsupported':return 'unsupported_nonabstention'
	try:
		a,b=reviewed_source(case['reference']),reviewed_source(proposal);validate_ace(b,ape,lex)
		proofs=[compatibility(a.contract,b.contract,s),compatibility(b.contract,a.contract,s)]
		return 'faithful' if all(p['status']=='compatible' for p in proofs) else 'changed_or_unproven'
	except (ValueError,RuntimeError,OSError):return 'invalid_dialect'

def main():
	p=argparse.ArgumentParser();p.add_argument('--input',type=Path,required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--ape',type=Path,required=True);p.add_argument('--lexicon',type=Path,required=True);p.add_argument('--z3',type=Path,required=True);a=p.parse_args();r=json.loads(a.input.read_text());cases=json.loads((HERE/'corpus.json').read_text());cases=[c for c in cases if c['id'] in r.get('case_ids',[x['id'] for x in cases])];proposals=r['proposal'].get('parsed');judge=r.get('judge',{}).get('parsed');s=Solver(a.z3);rows=[]
	for c in cases:
		label=score(c,proposals.get(c['id']),a.ape,a.lexicon,s) if isinstance(proposals,dict) else 'no_evaluable_response';rows.append({'id':c['id'],'reference_kind':c['kind'],'outcome':label,'judge':judge.get(c['id']) if isinstance(judge,dict) else None})
	result={'rows':rows,'counts':{v:sum(x['outcome']==v for x in rows) for v in sorted({x['outcome'] for x in rows})},'limitations':'Reviewed-template oracle, synthetic corpus, model adjudication is diagnostic only; timeout is not a translation-quality score.'};a.out.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2))
if __name__=='__main__':main()
