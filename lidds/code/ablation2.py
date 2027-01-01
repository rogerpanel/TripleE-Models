"""Ablation of the forest and its probabilities on the second data set, one scenario held out. Writes prob.npz."""
import os,sys,json
H=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+'/'
src=open(H+'code/evalid2.py').read().split('OUT={}')[0]; sys.argv=['x']; exec(src)
n_=len(V); pr=[i for i,v in enumerate(V) if v in PROC]; allc=list(range(n_+2)); no=lambda d:[c for c in allc if c not in d]
VARS={'all':allc,'no failed':no([n_]),'no variety':no([n_+1]),'no program start':no(pr),'only program start':pr,'only failed+variety':[n_,n_+1]}; sv={}
for gi,s in enumerate(S):
    tr=[d for d in D if d['scen']!=s and d['part'] in('validation','test/normal','test/normal_and_attack')]; te=[d for d in D if d['scen']==s and d['part'].startswith('test')]
    X=np.concatenate([nrm(raw(d)[1],d['scen']) for d in tr]); y=np.concatenate([d['y'] for d in tr]); ok=np.concatenate([np.arange(d['T'])<20 for d in tr]); g=np.concatenate([np.full(d['T'],i) for i,d in enumerate(tr)]); F=np.concatenate([nrm(raw(d)[1],s) for d in te])
    b=np.r_[0,np.cumsum([d['T'] for d in te])]; nn=np.array([not d['exploit'] for d in tr])[g]; h=sum(d['len'] for d in tr if not d['exploit'])/3600
    for v,c in VARS.items():
        m=RandomForestClassifier(300,min_samples_leaf=2,class_weight='balanced_subsample',n_jobs=2,random_state=gi).fit(X[ok][:,c],y[ok]); z=m.predict_proba(X[:,c])[:,1]; mx=np.full(len(tr),-np.inf); np.maximum.at(mx,g[nn],z[nn]); th=np.sort(mx[mx>-np.inf])[::-1][int(h)]
        p=m.predict_proba(F[:,c])[:,1]; hit=fa=0; hh=0
        for i,d in enumerate(te):
            w=p[b[i]:b[i+1]]>th; fa+=bool(w[d['y']==0].any()); hh+=(d['ex'][0][0]-d['t0'] if d['exploit'] else d['len'])/3600
            if d['exploit']: hit+=bool(w[np.where(d['y']==1)[0][:7]].any())
        print(json.dumps(dict(fold=s,var=v,found=hit,n=sum(d['exploit'] for d in te),fa=fa,h=hh)),flush=True)
        if v=='all': k=np.concatenate([np.arange(d['T'])<=(np.argmax(d['y'])+6 if d['exploit'] else 99) for d in te]); sv['p_'+s]=p[k]; sv['y_'+s]=np.concatenate([d['y'] for d in te])[k]
np.savez(H+'prob.npz',**sv)
