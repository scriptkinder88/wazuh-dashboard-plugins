// usage: node verify-custom-tree.js <worktree> <upstream tag>   (checks the files the custom patch changed: syntax and duplicate declarations)
const ts=require(process.env.TS_PATH || 'typescript'); const cp=require('child_process'); const path=require('path');
const [dir,tag]=process.argv.slice(2);
const files=cp.execSync(`git diff --name-only ${tag} HEAD`,{cwd:dir}).toString().split('\n').filter(f=>/\.(tsx?|jsx?)$/.test(f)&&!/\.test\./.test(f)).map(f=>path.join(dir,f));
const prog=ts.createProgram(files,{allowJs:true,jsx:ts.JsxEmit.Preserve,noResolve:true,noEmit:true,skipLibCheck:true,target:ts.ScriptTarget.ESNext,module:ts.ModuleKind.ESNext,types:[]});
const DUP=new Set([2451,2300,2393,2528,2440,2395,2323,2814]); let bad=[];
for(const f of files){ const sf=prog.getSourceFile(f); if(!sf){bad.push(path.relative(dir,f)+': not parsed');continue;}
  for(const d of prog.getSyntacticDiagnostics(sf)) bad.push(path.relative(dir,f)+': syntax '+ts.flattenDiagnosticMessageText(d.messageText,' ').slice(0,80));
  if(/\.tsx?$/.test(f)) for(const d of prog.getSemanticDiagnostics(sf)) if(DUP.has(d.code)) bad.push(path.relative(dir,f)+': TS'+d.code+' '+ts.flattenDiagnosticMessageText(d.messageText,' ').slice(0,80)); }
console.log(files.length+' files checked, '+bad.length+' problems'); bad.slice(0,6).forEach(b=>console.log('  '+b));
process.exit(bad.length?1:0);
