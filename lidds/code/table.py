"""Table of the second data set, from out.pkl. The two rows on recordings come from check.py and evalid2.py."""
import os,pickle; H=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
O=pickle.load(open(H+'/out.pkl','rb')); S=sorted({k[0] for k in O}); print('detector',*S,'all','false alarms per hour')
for a in('rule','unseen','isolation','logistic','forest'):
    o=[O[s,'clean',a] for s in S]; print(a,*[x['h30'] for x in o],sum(x['h30'] for x in o),round(sum(x['fa'] for x in o)/sum(x['h'] for x in o),2))
for k in('auc','nauc'): print('forest',k,*[round(O[s,'clean','forest'][k],2) for s in S])
