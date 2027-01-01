"""Tables and the clock figure of the security paper, from saved scores."""
import os; HOME=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+'/'
import sys,os,glob,numpy as np,warnings,datetime; warnings.filterwarnings('ignore')
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__))); O=HOME+'paper/'
import importlib
N=[('rule','One-line rule'),('unseen','Unseen calls'),('isolation','Isolation forest'),('logistic','Logistic regression'),('forest','Random forest')]
def load(p): sys.argv=['m',p]; import metrics; M=importlib.reload(metrics); return M
def row(M,v,a):
    D=list(M.OUT[v,a].values()); A=[r for r in D if 'hit' in r]; k=sum(r['hit'] for r in A); l,h=M.wil(k,len(A)); return k,l,h,sum(r['fa'] for r in D)/sum(r['h'] for r in D),M.auc(D),M.auc(D,True)
M={p:load(p) for p in ('exploit',)}; E=M['exploit']; b=''
main={a:row(E,'clean',a) for a,_ in N}; V=[('clean','As recorded'),('client+60s','Client log 60\\,s late'),('client-60s','Client log 60\\,s early'),('node2+60s','Node 2 clock 60\\,s late'),('no_client','Client log missing'),('no_node2','Node 2 missing'),('no_node1','Node 1 missing'),('loss50','50\\% of calls lost'),('loss90','90\\% of calls lost')]
v2=''.join(n+''.join(f' & {row(E,v,a)[0]} ({row(E,v,a)[3]:.2f})' for a in ('rule','unseen','logistic','forest'))+'\\\\\n' for v,n in V)
sc={a:row(load('scenario_clean'),'clean',a) for a,_ in N}; dr={a:row(load('exploitdrop_exec'),'clean',a) for a,_ in N}
for a,n in N: k,l,h,f,u,z=main[a]; b+=f'{n} & {k} & {l:.2f}--{h:.2f} & {f:.2f} & {u:.3f} & {z:.3f} & {sc[a][0]} & {dr[a][0]}\\\\\n'
SE,SS=load('stideexploit'),None; x=row(SE,'clean','stide_half'); SS=load('stidescenario'); y=row(SS,'clean','stide_half'); b+=f'STIDE & {x[0]} & {x[1]:.2f}--{x[2]:.2f} & {x[3]:.2f} & {x[4]:.3f} & {x[5]:.3f} & {y[0]} & --\\\\\n'
open(O+'tab_main.tex','w').write('\\begin{tabular}{lccccccc}\n\\toprule\n & \\multicolumn{5}{c}{Unseen exploit} & Unseen & Program-start\\\\\n\\cmidrule(lr){2-6}\nDetector & Found & 95\\% interval & False/h & AUROC & Null & scenario & calls removed\\\\\n\\midrule\n'+b+'\\bottomrule\n\\end{tabular}\n')
open(O+'tab_stress.tex','w').write('\\begin{tabular}{lcccc}\n\\toprule\nCondition & One-line rule & Unseen calls & Logistic regression & Random forest\\\\\n\\midrule\n'+v2+'\\bottomrule\n\\end{tabular}\n')
import matplotlib; matplotlib.use('Agg'); import matplotlib.pyplot as plt; plt.rcParams.update({'pdf.fonttype':42,'font.family':'DejaVu Sans','font.size':8,'axes.spines.top':False,'axes.spines.right':False})
x=[];y=[]
for f in ('lag0.txt','lag1.txt'):
    for l in open(HOME+f):
        k,v,*_=l.split()
        if 'NONE' in k: continue
        x.append(int(np.load(f'{HOME}win/{k}.npz')['t0'])/86400);y.append(int(v.split(':')[1]))
x=np.array(x);y=np.array(y);p=np.polyfit(x-x.min(),y,1); d=datetime.date(1970,1,1)+datetime.timedelta(days=int(x.min())); f,a=plt.subplots(figsize=(4.6,2.5)); g=np.linspace(0,np.ptp(x),2); a.plot(g,np.polyval(p,g),color='#c9c9c9',lw=2,zorder=1); a.plot(x-x.min(),y,'o',ms=4.5,color='#257de0',mec='white',mew=.6); a.set_xlabel(f'Days since the first attack run ({d.day} November 2023)'); a.set_ylabel('Client log behind\nsystem calls (s)'); a.grid(axis='y',color='#ececec',lw=.6); a.set_axisbelow(True); a.annotate(f'{p[0]:.1f} s per day',(6.2,57),xytext=(7,51),color='#444'); f.tight_layout(); f.savefig(O+'fig_clock.pdf'); f.savefig('/tmp/clock.png',dpi=130); print(p)
