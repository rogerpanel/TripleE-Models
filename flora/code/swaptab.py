"""Table of the exchange of backgrounds, from the logs of admin.py, admin_type.py, admin_swap.py and admin_mix.py."""
import os; HOME=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+'/'
import re,ast
R=HOME; L=lambda f:[l for l in open(R+f)]
base=[ast.literal_eval(l[:l.rindex(')')+1]) for l in L('admin.log') if l[0]=='(']; ty=[ast.literal_eval(l[:l.rindex(')')+1]) for l in L('admin_type.log') if l[0]=='(']
no=[x for x in base if x[1]=='without']; kind={0:3,1:3,2:2}
def sw(f):
    o=[]
    for l in L(f):
        m=re.search(r'type(\d) .*found (\d+) of 8.*of 8 (\[.*?\]) .*alone (\d+)',l)
        if m: x=re.search(r'as recorded: attacks (\d+) commands that alarm (\[.*?\]) .*2nd half (\d+) short (\d+)',l); o.append((int(m[1]),int(m[2]),ast.literal_eval(m[3]),int(m[4]),x and (int(x[1]),ast.literal_eval(x[2]),int(x[3]),int(x[4]))))
    return o
rng=lambda v:f'{min(v)}' if min(v)==max(v) else f'{min(v)}--{max(v)}'
S=sw('admin_swap.log'); X=sw('admin_mix.log'); k=range(3); print(len(no),len(ty),len(S),len(X),'mix extra false alarms',sum(x[4][2] for x in X),sum(x[4][3] for x in X),'background',sum(x[3] for x in X))
at=lambda o,i:rng([sum(x[i] if i==1 else x[4][0] for x in o if x[0]==t) for t in k])
rows=[('Without commands',str(sum(x[3] for x in no)),f'{sum(len(x[4]) for x in no)} of 64','--','--'),
('With other kinds of commands',rng([sum(x[3] for x in ty if x[1]==f'type{t}') for t in k]),f'{sum(len(x[4]) for x in ty)} of 64',at(S,1),f'{sum(map(sum,[x[2] for x in S]))} of {sum(len(x[2])*8 for x in S)}'),
('With commands and exchanged backgrounds',at(X,4),f'{sum(len(x[4][1]) for x in X)} of 64',at(X,1),f'{sum(map(sum,[x[2] for x in X]))} of {sum(len(x[2])*8 for x in X)}')]
for t in k: print('kind',t,'commands as recorded',sum(len(x[4][1]) for x in X if x[0]==t),'exchanged',sum(sum(x[2]) for x in X if x[0]==t))
open(R+'paper/tab_swap.tex','w').write('\\begin{tabular}{lcccc}\n\\toprule\n & \\multicolumn{2}{c}{As recorded} & \\multicolumn{2}{c}{Backgrounds exchanged}\\\\\n\\cmidrule(lr){2-3}\\cmidrule(lr){4-5}\nTraining of the forest & Attacks & Commands & Attacks & Commands\\\\\n\\midrule\n'+''.join(' & '.join(r)+'\\\\\n' for r in rows)+'\\bottomrule\n\\end{tabular}\n'); print(*rows,sep='\n')
