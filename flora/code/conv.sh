#!/bin/sh
# usage: conv.sh sysdig.zip out.tsv.gz ; one-second counts of system calls and of failed calls per container
unzip -p "$1" | LC_ALL=C mawk '{t=substr($1,1,10); if($4==">")c[t" "$2" "$6]++; else if($4=="<"){ if(index($0," res=-")||index($0," fd=-"))e[t" "$2" "$6]++ }}
END{for(k in c)print k,c[k],(k in e)?e[k]:0; for(k in e)if(!(k in c))print k,0,e[k]}' | sort | gzip > "$2"
