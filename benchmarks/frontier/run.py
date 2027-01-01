#!/usr/bin/env python3
"""Non-blind frontier positive control through existing deterministic gates."""
import argparse,json,subprocess,sys,tempfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]

def main():
	p=argparse.ArgumentParser()
	for name in ('ape','lexicon','quod','rust','out'):p.add_argument('--'+name,type=Path,required=True)
	a=p.parse_args();data=json.loads((HERE/'proposals.json').read_text());fc=json.loads((ROOT/'benchmarks/fidelity/corpus.json').read_text());cc=json.loads((ROOT/'benchmarks/codegen/corpus.json').read_text())
	assert set(data['fidelity'])=={c['id'] for c in fc} and set(data['codegen'])=={c['id'] for c in cc}
	span_count=0
	for c in fc:
		for span in data['fidelity'][c['id']]['evidence']:
			assert span and span in c['source'],(c['id'],span);span_count+=1
	with tempfile.TemporaryDirectory(prefix='robausam-frontier-') as t:
		d=Path(t);fi=d/'fidelity.json';fo=d/'fidelity-out.json';ci=d/'codegen.json';co=d/'codegen-out.json'
		fi.write_text(json.dumps({'proposal':{'parsed':{k:v['proposal'] for k,v in data['fidelity'].items()}}}))
		ci.write_text(json.dumps({'model':data['model'],'events':[{'type':'result','id':k,'content':v,'finish':'stop'} for k,v in data['codegen'].items()]}))
		subprocess.run([sys.executable,str(ROOT/'benchmarks/fidelity/evaluate.py'),'--input',str(fi),'--out',str(fo),'--ape',str(a.ape),'--lexicon',str(a.lexicon),'--z3',str(a.quod/'z3')],check=True)
		subprocess.run([sys.executable,str(ROOT/'benchmarks/codegen/evaluate.py'),'--input',str(ci),'--out',str(co),'--quod',str(a.quod),'--rust',str(a.rust)],check=True)
		r={'model':data['model'],'method':data['method'],'literal_source_spans_verified':span_count,'fidelity':json.loads(fo.read_text()),'codegen':json.loads(co.read_text()),'limitations':'Reference-visible positive control, not a blind model accuracy benchmark. Exact span presence is not semantic evidence sufficiency. Native results are disposable; no signing or production integration.'};a.out.write_text(json.dumps(r,indent=2)+'\n');print(json.dumps({'literal_source_spans_verified':span_count,'fidelity':r['fidelity']['counts'],'codegen':r['codegen']['counts'],'runtime_cases':r['codegen']['runtime_cases']},indent=2))
if __name__=='__main__':main()
