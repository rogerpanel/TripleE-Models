"""Second dataset, plan v2.1. usage: evalid2.py [drop]"""
import os; HOME=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+'/'
import pickle,sys,numpy as np,warnings; warnings.filterwarnings('ignore')
from sklearn.ensemble import RandomForestClassifier,IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import GroupKFold
from sklearn.metrics import roc_auc_score
W=5; DROP='drop' in sys.argv; PROC={'execve','clone','fork','vfork','wait4','exit_group','arch_prctl','set_tid_address','pipe','pipe2','dup','dup2','setpgid','getpgrp','getppid'}
D=pickle.load(__import__('gzip').open(HOME+'all.pkl.gz','rb')); V=sorted({a[1] for d in D for a in d['c']}); VI={v:i for i,v in enumerate(V)}; S=sorted({d['scen'] for d in D}); print(len(V),'call names')
for d in D:
    A=np.zeros((d['T'],len(V)),np.int32); e=np.zeros(d['T'],np.int32)
    for (j,k),(n,x) in d['c'].items(): A[j,VI[k]]+=max(n,1); e[j]+=x      # a return without its entry counts as one call
    if DROP: A[:,[VI[v] for v in V if v in PROC]]=0
    y=np.zeros(d['T'],int)
    if d['exploit']: y[int((d['ex'][0][0]-d['t0'])//W):]=1
    d.update(A=A,e=e,y=y)
def raw(d,keep=1.,r=None):
    A,e=(d['A'],d['e']) if keep==1 else (r.binomial(d['A'],keep),r.binomial(d['e'],keep)); return A,np.concatenate([np.log1p(A),np.log1p(e)[:,None],(A>0).sum(1)[:,None]],1)
REF={}
for s in S:
    q=[raw(d) for d in D if d['scen']==s and d['part']=='training']; L=np.concatenate([x[1] for x in q]); REF[s]=(L.mean(0),np.maximum(L.std(0),.25),np.concatenate([x[0] for x in q]).max(0)>0)
    print(s,'calls in training',int(REF[s][2].sum()),'execve in training',bool(REF[s][2][VI['execve']]))
nrm=lambda L,s:np.clip((L-REF[s][0])/REF[s][1],-20,20)
def wil(k,n,z=1.96): p=k/n;d=1+z*z/n;m=(p+z*z/2/n)/d;w=z*np.sqrt(p*(1-p)/n+z*z/4/n/n)/d; return m-w,m+w
OUT={}
for gi,s in enumerate(S):
    tr=[d for d in D if d['scen']!=s and d['part'] in('validation','test/normal','test/normal_and_attack')]; te=[d for d in D if d['scen']==s and d['part'].startswith('test')]
    X=np.concatenate([nrm(raw(d)[1],d['scen']) for d in tr]); y=np.concatenate([d['y'] for d in tr]); ok=np.concatenate([np.ones(d['T'],bool) if d['T']<20 else (np.arange(d['T'])<20) for d in tr]); g=np.concatenate([np.full(d['T'],i) for i,d in enumerate(tr)])
    M={'forest':RandomForestClassifier(300,min_samples_leaf=2,class_weight='balanced_subsample',n_jobs=4,random_state=gi).fit(X[ok],y[ok]),'logistic':make_pipeline(StandardScaler(),LogisticRegression(max_iter=500,class_weight='balanced')).fit(X[ok],y[ok]),'isolation':IsolationForest(n_estimators=200,random_state=gi,n_jobs=4).fit(X[(y==0)&ok])}
    f={'forest':lambda F:M['forest'].predict_proba(F)[:,1],'logistic':lambda F:M['logistic'].decision_function(F),'isolation':lambda F:-M['isolation'].score_samples(F)}; th={}
    for a in M:
        z=f[a](X); n=np.array([not d['exploit'] for d in tr])[g]; mx=np.full(len(tr),-np.inf); np.maximum.at(mx,g[n],z[n]); mx=np.sort(mx[mx>-np.inf])[::-1]; h=sum(d['len'] for d in tr if not d['exploit'])/3600; th[a]=mx[int(h)]
    th.update(rule=0,unseen=0)
    for v,keep in((('clean',1.),) if DROP else (('clean',1.),('loss50',.5),('loss90',.1))):
        r=np.random.default_rng(gi); q=[raw(d,keep,r) for d in te]; F=np.concatenate([nrm(x[1],s) for x in q]); A=np.concatenate([x[0] for x in q]); Z={a:f[a](F) for a in M}
        Z['unseen']=((A>0)&~REF[s][2]).sum(1).astype(float); Z['rule']=(A[:,VI['execve']]>0)*float(not REF[s][2][VI['execve']])
        b=np.r_[0,np.cumsum([d['T'] for d in te])]; yt=np.concatenate([d['y'] for d in te])
        for a,z in Z.items():
            al=z>th[a]; o=dict(hit=0,h30=0,null=0,n=0,fa=0,h=0,delay=[]); ps=[];ns=[];nl=[]
            for i,d in enumerate(te):
                w=al[b[i]:b[i+1]]; zz=z[b[i]:b[i+1]]; yy=d['y']; o['fa']+=bool(w[yy==0].any()); o['h']+=(d['ex'][0][0]-d['t0'] if d['exploit'] else d['len'])/3600; ns.append(zz[yy==0])
                if d['exploit']:
                    p=np.where(yy==1)[0]; p30=p[:7]; o['n']+=1; o['hit']+=bool(w[p].any()); o['h30']+=bool(w[p30].any()); j=max(0,p[0]-len(p)); o['null']+=bool(w[j:p[0]].any()); ps.append(zz[p30]); nl.append(zz[j:p[0]])
            ns=np.concatenate(ns); auc=lambda p:roc_auc_score(np.r_[np.ones(sum(map(len,p))),np.zeros(len(ns))],np.r_[np.concatenate(p),ns]); o.update(auc=auc(ps),nauc=auc(nl)); OUT[s,v,a]=o
    # can the time before an exploit be told from an attack-free recording?
    P=[d for d in te if d['exploit'] and d['y'].argmax()>0]; N=[d for d in te if not d['exploit'] ]; r=np.random.default_rng(gi); N=[N[i] for i in r.permutation(len(N))[:len(P)]]
    xs=[(nrm(raw(d)[1],s)[0],int(d['exploit'])) for d in P+N]; Xp=np.array([x[0] for x in xs]); yp=np.array([x[1] for x in xs]); z=np.zeros(len(yp))
    for a,b_ in GroupKFold(5).split(Xp,yp,np.random.default_rng(1).permutation(len(yp))): z[b_]=RandomForestClassifier(300,min_samples_leaf=2,n_jobs=4,random_state=0).fit(Xp[a],yp[a]).predict_proba(Xp[b_])[:,1]
    print(s,'first window, attack recording or attack-free recording: AUROC',round(roc_auc_score(yp,z),3),len(P),flush=True)
pickle.dump(OUT,open(HOME+'out%s.pkl'%('_drop' if DROP else ''),'wb'))
for v in sorted({k[1] for k in OUT}):
    print('\n##',v,'drop' if DROP else '')
    for a in('rule','unseen','isolation','logistic','forest'):
        o=[OUT[s,v,a] for s in S]; k=sum(x['h30'] for x in o); n=sum(x['n'] for x in o); l,h=wil(k,n)
        print(f"{a:10} 30s {k}/{n} {l:.2f}-{h:.2f} end {sum(x['hit'] for x in o)} FA/h {sum(x['fa'] for x in o)/sum(x['h'] for x in o):.2f} null {sum(x['null'] for x in o)} | "+' '.join(f"{s[:13]}:{x['h30']}/{x['n']},{x['fa']/x['h']:.1f},{x['auc']:.2f},{x['nauc']:.2f}" for s,x in zip(S,o)))
