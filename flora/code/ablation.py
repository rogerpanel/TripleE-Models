"""Ablation of feature groups for the forest, unseen exploit. usage: ablation.py SHARD/N"""
import sys,os,numpy as np,warnings,json; warnings.filterwarnings('ignore')
shard=sys.argv[1]; sys.argv=['x','exploit','9/10','_none']; src=open(os.path.dirname(os.path.abspath(__file__))+'/evalids.py').read().split('for gi,g in enumerate(G):')[0]; exec(src)
from metrics_lib import events_plain
m,n=map(int,shard.split('/')); V=len(VOC); pr=[i for i,v in enumerate(VOC) if v in PROC]; allc=list(range(V+5)); cl=[V+2,V+3,V+4]
B0={k:v[0] for k,v in B.items()}; EXTRA='drop_exec'; B1={k:feats(z)[0] for k,z in Z.items()}; del B
no=lambda d:[c for c in allc if c not in d]
VARS={'all':(B0,allc),'no client':(B0,no(cl)),'no failed':(B0,no([V])),'no variety':(B0,no([V+1])),'no program start':(B1,allc),'only program start':(B0,pr),'only client':(B0,cl),'only failed+variety':(B0,[V,V+1])}
for gi,g in enumerate(G):
    if gi%n!=m: continue
    te=[k for k in Z if fold[k]==g]; tr=[k for k in Z if fold[k]!=g]; ho=[k for k in Z if fold[k]=='NONE' and (int(k[-1])+gi)%2==0]; te+=ho; tr=[k for k in tr if k not in ho]
    r=np.random.default_rng(gi); IX={}
    for k in tr: ix=np.argwhere(np.repeat((Y[k]==0)[None],len(B0[k]),0)); IX[k]=ix[r.permutation(len(ix))[:300]]
    for v,(F,c) in VARS.items():
        P=np.concatenate([F[k][int(Z[k]['target'])][Y[k]==1] for k in tr if int(Z[k]['target'])>=0])[:,c]; Q=np.concatenate([F[k][IX[k][:,0],IX[k][:,1]] for k in tr])[:,c]
        f=RandomForestClassifier(300,min_samples_leaf=2,class_weight='balanced_subsample',n_jobs=2,random_state=gi).fit(np.vstack([P,Q]),np.r_[np.ones(len(P)),np.zeros(len(Q))])
        ks=tr+te; s=f.predict_proba(np.concatenate([F[k][:,:,c].reshape(-1,len(c)) for k in ks]))[:,1]; S={};i=0
        for k in ks: q=F[k].shape[0]*F[k].shape[1]; S[k]=s[i:i+q].reshape(F[k].shape[:2]).max(0); i+=q
        H=sum((Y[k]==0).sum() for k in tr)*W/3600; u=np.unique(np.concatenate([S[k][Y[k]==0] for k in tr])); lo,hi=0,len(u)-1
        while lo<hi:
            j=(lo+hi)//2
            if sum(events_plain(S[k],Y[k]==0,u[j]) for k in tr)/H<=1: hi=j
            else: lo=j+1
        print(json.dumps(dict(fold=g,var=v,found=sum(bool((S[k][Y[k]==1]>u[lo]).any()) for k in te if (Y[k]==1).any()),n=sum(bool((Y[k]==1).any()) for k in te),fa=sum(events_plain(S[k],Y[k]==0,u[lo]) for k in te),h=float(sum((Y[k]==0).sum() for k in te)*W/3600))),flush=True)
