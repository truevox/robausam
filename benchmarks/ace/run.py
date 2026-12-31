"""Deterministic parser smoke/contrast test; not a semantic-equivalence prover."""
import argparse, hashlib, json, re, subprocess, time, xml.etree.ElementTree as ET
from pathlib import Path
HERE=Path(__file__).resolve().parent

def signature(text):
	# Remove APE's sentence/token source locations, not semantic predicates.
	return re.sub(r'-\d+/\d+(?=[,\)\]])','',text)

def parser(command, text):
	start=time.monotonic()
	p=subprocess.run(command+['-text',text,'-ulexfile',str(HERE/'lexicon.pl'),'-cdrs','-cparaphrase','-cfol'],capture_output=True,text=True,timeout=15,check=True)
	r=ET.fromstring(p.stdout)
	d={k:r.findtext(k) or '' for k in ('drs','paraphrase','fol')}
	d['messages']=[m.attrib for m in r.findall('./messages/*')]
	d['parsed']=bool(d['fol']) and not any(m.get('importance')=='error' for m in d['messages'])
	d['warning_free']=not d['messages']
	d['elapsed_ms']=round((time.monotonic()-start)*1000,2)
	return d

def equivalent_serialization(a,b):
	return a['parsed'] and b['parsed'] and signature(a['fol'])==signature(b['fol'])

def main():
	ap=argparse.ArgumentParser();ap.add_argument('--command',nargs='+',required=True,help='APE command; use executable or wrapper');ap.add_argument('--out',type=Path,required=True);args=ap.parse_args()
	rows=[]
	for case in json.loads((HERE/'corpus.json').read_text()):
		text=case['ace'] or case['probe'];a=parser(args.command,text); b=parser(args.command,a['paraphrase']) if a['parsed'] and a['paraphrase'] else None
		m=parser(args.command,case['mutant']) if case.get('mutant') else None
		row={'id':case['id'],'kind':'candidate' if case['ace'] else 'probe','input':text,'parse':a,'roundtrip':b,'same_serialized_fol':bool(b and equivalent_serialization(a,b)),'mutant':m,'mutant_distinguished':None if m is None or not (a['parsed'] and m['parsed']) else not equivalent_serialization(a,m)}
		rows.append(row);print(case['id'],a['parsed'],a['warning_free'],row['same_serialized_fol'],row['mutant_distinguished'],flush=True)
	result={'corpus_sha256':hashlib.sha256((HERE/'corpus.json').read_bytes()).hexdigest(),'lexicon_sha256':hashlib.sha256((HERE/'lexicon.pl').read_bytes()).hexdigest(),'rows':rows}
	args.out.write_text(json.dumps(result,indent=2)+'\n')
if __name__=='__main__':main()
