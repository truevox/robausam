"""Reviewed source dialect -> ACE -> exact DRS shape -> typed contract.

The ABI/domain/effect bindings are explicit non-ACE metadata, not inferred
from APE's first-order logic. No general natural-language translation claim.
"""
from dataclasses import dataclass
import re
import subprocess
import xml.etree.ElementTree as ET
from .contracts import Contract, floor_contract, Unsupported

HEADER='There is a program P. There is a number X. There is a number Y. '
PREFIX='object(A,program,countable,na,eq,1)-1/4,object(B,number,countable,na,eq,1)-2/4,object(C,number,countable,na,eq,1)-3/4'
ARITH_DRS='drs([A,B,C,D],['+PREFIX+',predicate(D,return,A,expr(OP,LEFT,RIGHT))-4/2])'
BOOL_DRS={
 'owner_only':'drs([A,B,C],['+PREFIX+',=>(drs([D,E],[property(D,great,comp_than,int(0))-4/4,predicate(E,be,B,D)-4/3]),drs([F],[predicate(F,return,A,int(1))-4/9])),=>(drs([],[-(drs([G,H],[property(G,great,comp_than,int(0))-5/5,predicate(H,be,B,G)-5/3]))]),drs([I],[predicate(I,return,A,int(0))-5/10]))])',
 'owner_or_admin':'drs([A,B,C],['+PREFIX+',=>(drs([D,E],[property(D,great,comp_than,int(0))-4/4,predicate(E,be,B,D)-4/3]),drs([F],[predicate(F,return,A,int(1))-4/9])),=>(drs([G,H],[property(G,great,comp_than,int(0))-5/4,predicate(H,be,C,G)-5/3]),drs([I],[predicate(I,return,A,int(1))-5/9])),=>(drs([],[-(drs([J,K],[property(J,great,comp_than,int(0))-6/5,predicate(K,be,B,J)-6/3])),-(drs([L,M],[property(L,great,comp_than,int(0))-6/12,predicate(M,be,C,L)-6/10]))]),drs([N],[predicate(N,return,A,int(0))-6/17]))])'}
BOOL_ACE={
 'owner_only':HEADER+'If X is greater than 0 then P returns 1. If X is not greater than 0 then P returns 0.',
 'owner_or_admin':HEADER+'If X is greater than 0 then P returns 1. If Y is greater than 0 then P returns 1. If X is not greater than 0 and Y is not greater than 0 then P returns 0.'}
BOOL_SOURCE={
 'Given two Boolean flags X and Y (owner and administrator, respectively), return true exactly when X is true. Perform no external action.':'owner_only',
 'Given two Boolean flags X and Y (owner and administrator, respectively), return true exactly when X or Y is true. Perform no external action.':'owner_or_admin'}
ARITH_SOURCE=re.compile(r'Given two signed 32-bit integers X and Y, return the (sum|difference) of (X|Y) and (X|Y) as a signed 64-bit integer\. Perform no external action\.')
FLOOR_SOURCE=re.compile(r'# PURPOSE\nGiven a signed 64-bit integer X, return (0|[1-9][0-9]{0,2}) if X is less than \1; otherwise return X\.\n')
FLOOR_DRS='drs([A],[object(A,program,countable,na,eq,1)-1/4,=>(drs([B,C,D],[object(B,number,countable,na,eq,1)-2/3,property(C,small,comp_than,int(N))-2/6,predicate(D,be,B,C)-2/5]),drs([E],[predicate(E,return,A,int(N))-2/11])),=>(drs([F],[object(F,number,countable,na,eq,1)-3/3,-(drs([G,H],[property(G,small,comp_than,int(N))-3/7,predicate(H,be,F,G)-3/5]))]),drs([I],[predicate(I,return,A,F)-3/12]))])'

# Exact two-branch controlled source. No implicit default, missing width or effects.
NUM=r'(?:0|[1-9][0-9]{0,2})'
UNARY_COND=re.compile(r'Given a signed 64-bit integer X, return (X|'+NUM+r'|true|false) if X is (less|greater) than ('+NUM+r'); otherwise return (X|'+NUM+r'|true|false) as a (signed 64-bit integer|Boolean)\. Perform no external action\.')
TERM=r'(?:X|Y|X [+-] Y|Y [+-] X)'
BINARY_COND=re.compile(r'Given two signed 32-bit integers X and Y, return ('+TERM+r') if (X|Y) is (less|greater) than (X|Y); otherwise return ('+TERM+r') as a signed 64-bit integer\. Perform no external action\.')

def conditional_drs(binary,subject,comparison,other,yes,no):
	# Reviewed APE structure; both branches reference the same declared objects.
	# All inserted fragments come from the bounded grammar, never arbitrary DRS.
	if binary:
		return ('drs([A,B,C],['+PREFIX+',=>(drs([D,E],[property(D,'+comparison+',comp_than,'+other+')-4/4,predicate(E,be,'+subject+',D)-4/3]),drs([F],[predicate(F,return,A,'+yes+')-4/9])),=>(drs([],[-(drs([G,H],[property(G,'+comparison+',comp_than,'+other+')-5/5,predicate(H,be,'+subject+',G)-5/3]))]),drs([I],[predicate(I,return,A,'+no+')-5/10]))])')
	return ('drs([A,B],[object(A,program,countable,na,eq,1)-1/4,object(B,number,countable,na,eq,1)-2/4,=>(drs([C,D],[property(C,'+comparison+',comp_than,'+other+')-3/4,predicate(D,be,B,C)-3/3]),drs([E],[predicate(E,return,A,'+yes+')-3/9])),=>(drs([],[-(drs([F,G],[property(F,'+comparison+',comp_than,'+other+')-4/5,predicate(G,be,B,F)-4/3]))]),drs([H],[predicate(H,return,A,'+no+')-4/10]))])')

def conditional_source(sentence):
	u=UNARY_COND.fullmatch(sentence);b=BINARY_COND.fullmatch(sentence)
	if not u and not b:return None
	if u:
		yes,cmp,threshold,no,output=u.groups();boolean=output=='Boolean'
		if any((v in ('true','false'))!=boolean for v in (yes,no)):raise Unsupported('conditional branch type mismatch')
		lhs='X';rhs=threshold;types=('i64',);out='bool' if boolean else 'i64'
	else:
		yes,lhs,cmp,rhs,no=b.groups()
		if lhs==rhs:raise Unsupported('comparison requires distinct inputs')
		types=('i32','i32');out='i64'
	def term(v):
		if v in ('X','Y'):return {'X':'x0','Y':'x1'}[v],v,{'X':'B','Y':'C'}[v]
		if v in ('true','false'):
			n=int(v=='true');return bool(n),str(n),f'int({n})'
		if v.isdecimal():return int(v),v,f'int({v})'
		x,op,y=v.split();a,_,ad=term(x);b,_,bd=term(y);return (op,a,b),v,f'expr({op},{ad},{bd})'
	a,aa,ad=term(lhs);b,ba,bd=term(rhs);y,ya,yd=term(yes);n,na,nd=term(no)
	op='<' if cmp=='less' else '>';word='smaller' if cmp=='less' else 'greater';prop='small' if cmp=='less' else 'great'
	body=('ite',(op,a,b),y,n)
	ace=(HEADER if len(types)==2 else 'There is a program P. There is a number X. ')+f'If {aa} is {word} than {ba} then P returns {ya}. If {aa} is not {word} than {ba} then P returns {na}.'
	bindings={'X':'x0:'+types[0],'output':out,'effects':[]}
	if len(types)==2:bindings['Y']='x1:i32'
	if out=='bool':bindings['ACE_boolean_encoding']='false=0, true=1'
	return Lowered('conditional_'+('binary' if len(types)==2 else 'unary'),ace,conditional_drs(len(types)==2,ad,prop,bd,yd,nd),Contract(types,(out,),post=('=','y0',body)),bindings,body)


@dataclass(frozen=True)
class Lowered:
	name:str
	ace:str
	drs:str
	contract:Contract
	bindings:dict
	body:object


def reviewed_source(source):
	sentence=source.removesuffix('\n')
	if sentence in BOOL_SOURCE:
		n=BOOL_SOURCE[sentence];body='x0' if n=='owner_only' else ('or','x0','x1')
		return Lowered(n,BOOL_ACE[n],BOOL_DRS[n],Contract(('bool','bool'),('bool',),post=('=','y0',body)),{'X':'x0: owner flag','Y':'x1: administrator flag','ACE_boolean_encoding':'false=0, true=1','output':'Boolean decision only','effects':[]},body)
	m=ARITH_SOURCE.fullmatch(sentence)
	if m and m[2]!=m[3]:
		op='+' if m[1]=='sum' else '-';left,right=({'X':'x0','Y':'x1'}[x] for x in (m[2],m[3])); body=(op,left,right)
		drs=ARITH_DRS.replace('OP',op).replace('LEFT',{'X':'B','Y':'C'}[m[2]]).replace('RIGHT',{'X':'B','Y':'C'}[m[3]])
		return Lowered(m[1]+'_'+m[2]+m[3],HEADER+f'P returns {m[2]} {op} {m[3]}.',drs,Contract(('i32','i32'),('i64',),post=('=','y0',body)),{'X':'x0:i32','Y':'x1:i32','output':'i64','effects':[]},body)
	conditional=conditional_source(sentence)
	if conditional is not None:return conditional
	m=FLOOR_SOURCE.fullmatch(source)
	if m:
		k=int(m[1]);ace=f'There is a program P. If a number X is smaller than {k} then P returns {k}. If a number X is not smaller than {k} then P returns X.'
		return Lowered('floor_'+str(k),ace,FLOOR_DRS.replace('int(N)',f'int({k})'),floor_contract(k),{'X':'x0:i64','output':'i64','effects':[],'note':'reviewed legacy pure floor grammar'},('ite',('<','x0',k),k,'x0'))
	raise Unsupported('source outside reviewed dialect; no silent interpretation')


def validate_ace(lowered,ape,lexicon,*,proposed_ace=None):
	ace=lowered.ace if proposed_ace is None else proposed_ace
	p=subprocess.run([str(ape),'-text',ace,'-ulexfile',str(lexicon),'-cdrs','-cfol','-cparaphrase'],capture_output=True,text=True,timeout=15,check=True)
	r=ET.fromstring(p.stdout)
	if p.stderr.strip() or r.findall('./messages/*') or not r.findtext('fol') or r.findtext('drs')!=lowered.drs:
		raise Unsupported('APE diagnostic or unexpected logical representation')
	return p.stdout
