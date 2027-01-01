"""Detection scores per run and decision. usage: evalids.py SPLIT(exploit|scenario) SHARD/N [drop_exec]"""
import os; HOME=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+'/'
import glob,os,sys,numpy as np,warnings; warnings.filterwarnings('ignore')
from sklearn.ensemble import RandomForestClassifier,IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
R=HOME; W=5; CAL=slice(2,60)
split,sh=sys.argv[1:3]; EXTRA=sys.argv[3] if len(sys.argv)>3 else ''; m,n=map(int,sh.split('/'))
F=sorted(glob.glob(R+'win/*.npz')); Z={os.path.basename(f)[:-4]:dict(np.load(f)) for f in F}
VOC=sorted({v for z in Z.values() for v in z['V'].tolist()}); PROC={'execve','clone','fork','vfork','wait4','exit_group','arch_prctl','set_tid_address','pipe','pipe2','dup','dup2','setpgid','getpgrp','getppid'}
svc=lambda p:'-'.join(str(p).split('-')[:-2]) if True else p
def feats(z,shift_client=0,shift_node2=0,client=True,node=(1,2),keep=1.,seed=0):
    X=z['X'];E=z['E'];C=z['C'];T=X.shape[1]//W; r=np.random.default_rng(seed)
    if keep<1: X=r.binomial(X,keep);E=r.binomial(E,keep)
    if shift_node2: k=z['node']==2; X=X.copy();E=E.copy(); X[k]=np.roll(X[k],shift_node2,1);E[k]=np.roll(E[k],shift_node2,1); X[k,:shift_node2]=0;E[k,:shift_node2]=0
    if shift_client: C=np.roll(C,shift_client,0); (C.__setitem__(slice(0,shift_client),0) if shift_client>0 else C.__setitem__(slice(shift_client,None),0))
    w=lambda a:a[:,:T*W].reshape(a.shape[0],T,W,-1).sum(2)
    A=np.zeros((X.shape[0],T,len(VOC)),np.float32); A[:,:,[VOC.index(v) for v in z['V']]]=w(X); e=w(E)[...,0]; c=w(C[None])[0]
    if EXTRA=='drop_exec': A[:,:,[VOC.index(v) for v in VOC if v in PROC]]=0
    L=np.concatenate([np.log1p(A),np.log1p(e)[...,None],(A>0).sum(2)[...,None]],2)
    cl=np.stack([np.log1p(c[:,0]),np.log1p(c[:,1]),np.log1p(c[:,2]/np.maximum(c[:,0],1))],1)*client; L=np.concatenate([L,np.repeat(cl[None],len(L),0)],2)
    mu=L[:,CAL].mean(1,keepdims=True);sd=L[:,CAL].std(1,keepdims=True); N=np.clip((L-mu)/np.maximum(sd,.25),-20,20).astype(np.float32)
    k=np.isin(z['node'],node); return N,A,k
def labels(z):                                                   # 1 attack, 0 clean, -1 not scored
    T=z['X'].shape[1]//W; s=np.arange(T)*W; y=np.zeros(T,int); y[:2]=-1
    if len(z['iv']):
        a,b=z['iv']-z['t0']; y[(s<b+60)&(s+W>a)]=-1; y[(s<b)&(s+W>a)]=1
    return y
Y={k:labels(z) for k,z in Z.items()}; B={k:feats(z) for k,z in Z.items()}
fold={k:(k.split('.')[1] if split=='exploit' else k.split('.')[0]) for k in Z}; G=sorted(set(fold.values())-{'NONE'})
VAR={'clean':{}}
for s in (5,15,60): VAR[f'client-{s}s']=dict(shift_client=-s); VAR[f'client+{s}s']=dict(shift_client=s); VAR[f'node2+{s}s']=dict(shift_node2=s)
VAR.update({'no_client':dict(client=False),'no_node1':dict(node=(2,)),'no_node2':dict(node=(1,)),'loss50':dict(keep=.5),'loss90':dict(keep=.1)})
if EXTRA: VAR={'clean':{}}
os.makedirs(R+'scores',exist_ok=True)
for gi,g in enumerate(G):
    if gi%n!=m: continue
    te=[k for k in Z if fold[k]==g]; tr=[k for k in Z if fold[k]!=g]
    if split=='exploit':                                          # runs without attack: four in training, four in test, by repeat
        ho=[k for k in Z if fold[k]=='NONE' and (int(k[-1])+gi)%2==0]; te+=ho; tr=[k for k in tr if k not in ho]
    seen={}
    for k in tr:
        N,A,_=B[k]; ok=Y[k]==0
        for i,p in enumerate(Z[k]['pods']): seen[svc(p)]=seen.get(svc(p),0)+(A[i][ok]>0).any(0)
    r=np.random.default_rng(gi); P=[];Q=[];rest={}
    for k in tr:
        N,A,_=B[k];t=int(Z[k]['target']); 
        if t>=0: P.append(N[t][Y[k]==1])
        ix=np.argwhere(np.repeat((Y[k]==0)[None],len(N),0)); ix=ix[r.permutation(len(ix))[:300]]; Q.append(N[ix[:,0],ix[:,1]])
    P=np.concatenate(P);Q=np.concatenate(Q); X=np.vstack([P,Q]);y=np.r_[np.ones(len(P)),np.zeros(len(Q))]
    M={'forest':RandomForestClassifier(300,min_samples_leaf=2,class_weight='balanced_subsample',n_jobs=1,random_state=gi).fit(X,y),'logistic':make_pipeline(StandardScaler(),LogisticRegression(max_iter=500,class_weight='balanced')).fit(X,y),'isolation':IsolationForest(n_estimators=200,random_state=gi).fit(Q)}
    ex=VOC.index('execve'); o={}
    def score(k,F):
        N,A,keep=F; S={}; f=N.reshape(-1,N.shape[2])
        S['forest']=M['forest'].predict_proba(f)[:,1].reshape(N.shape[:2]);S['logistic']=M['logistic'].decision_function(f).reshape(N.shape[:2]);S['isolation']=-M['isolation'].score_samples(f).reshape(N.shape[:2])
        S['rule']=((A[:,:,ex]>0)&~(A[:,CAL,ex]>0).any(1)[:,None]).astype(float); S['unseen']=np.stack([((A[i]>0)&(seen.get(svc(p),np.zeros(len(VOC)))==0)).sum(1) for i,p in enumerate(Z[k]['pods'])]).astype(float)
        for a,s in S.items():
            s=s.copy(); s[~keep]=s.min(); yield a,s.max(0).astype(np.float32)
    for k in tr:
        for a,s in score(k,B[k]): o[f'tr|{k}|clean|{a}']=s
    for v,kw in VAR.items():
        for k in te:
            for a,s in score(k,B[k] if v=='clean' else feats(Z[k],**kw)): o[f'te|{k}|{v}|{a}']=s
        print(split,g,v,flush=True)
    imp=np.argsort(-M['forest'].feature_importances_)[:12]; o['imp']=np.array([(VOC+['failed','distinct','c_rate','c_fail','c_dur'])[i]+f":{M['forest'].feature_importances_[i]:.3f}" for i in imp]); o['npos']=len(P)
    np.savez_compressed(f'{R}scores/{split}{EXTRA}.{g}.npz',**o)
