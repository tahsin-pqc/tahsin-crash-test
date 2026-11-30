import {useState,useEffect} from 'react'
const API=(import.meta as any).env.DEV?'/api':''
type J=any
export default function App(){
  const [tok,setTok]=useState<string>(''),[msg,setMsg]=useState(''),[email,setEmail]=useState(''),[pw,setPw]=useState(''),[totp,setTotp]=useState(''),[needMfa,setNeedMfa]=useState(false)
  const [projects,setProjects]=useState<J[]>([]),[pid,setPid]=useState(''),[name,setName]=useState(''),[assets,setAssets]=useState<J>(null),[graph,setGraph]=useState<J>(null)
  const [fmt,setFmt]=useState('cbom'),[job,setJob]=useState<J>(null),[report,setReport]=useState<J>(null),[mfa,setMfa]=useState<J>(null)
  async function call(path:string,opt:RequestInit={},json=true):Promise<J>{
    const r=await fetch(API+path,{...opt,headers:{...(opt.headers||{}),...(tok?{Authorization:'Bearer '+tok}:{}),...(json&&opt.body?{'Content-Type':'application/json'}:{})}})
    const b=await r.json().catch(()=>({})); if(!r.ok) throw new Error(typeof b.detail==='string'?b.detail:JSON.stringify(b.detail)||r.statusText); return b}
  const run=(f:()=>Promise<void>)=>f().then(()=>setMsg('')).catch(e=>setMsg(String(e.message)))
  const login=()=>run(async()=>{try{const b=await call('/auth/login',{method:'POST',body:JSON.stringify({email,password:pw,totp:totp||''})});setTok(b.token);setNeedMfa(false)}catch(e:any){if(e.message==='mfa_required')setNeedMfa(true);throw new Error(e.message==='mfa_required'?'Enter your 6-digit code':e.message)}})
  const load=()=>run(async()=>setProjects(await call('/projects')))
  useEffect(()=>{if(tok)load()},[tok])
  const upload=(f:File)=>run(async()=>{const fd=new FormData();fd.append('file',f);const r=await call(`/projects/${pid}/imports?fmt=${fmt}`,{method:'POST',body:fd},false);setMsg(`Imported ${r.assets} assets from ${r.source.format}`);setAssets(await call(`/projects/${pid}/assets`));setGraph(await call(`/projects/${pid}/graph`))})
  if(!tok) return <><header><b>Tahsin Migration Crash-Test Engine</b></header><main><section><h2>Sign in</h2>
    <input placeholder="email" value={email} onChange={e=>setEmail(e.target.value)}/><input type="password" placeholder="password" value={pw} onChange={e=>setPw(e.target.value)}/>
    {needMfa&&<input placeholder="TOTP code" value={totp} onChange={e=>setTotp(e.target.value)} maxLength={8}/>}<button onClick={login}>Sign in</button>
    <div className="err">{msg}</div></section></main></>
  return <><header><b>Tahsin Migration Crash-Test Engine</b><button className="alt" onClick={()=>setTok('')}>Sign out</button></header><main>
    <div className="note">Results come from tests actually run by the engine. Timings include process start and are relative only. Nothing here certifies a migration as safe.</div>
    <div className="err">{msg}</div>
    <section><h2>Projects</h2><input placeholder="new project name" value={name} onChange={e=>setName(e.target.value)}/><button onClick={()=>run(async()=>{await call('/projects',{method:'POST',body:JSON.stringify({name})});setName('');await load()})}>Create</button>
      <select value={pid} onChange={e=>setPid(e.target.value)}><option value="">select project</option>{projects.map(p=><option key={p.id} value={p.id}>{p.name}</option>)}</select></section>
    <section><h2>Security (MFA)</h2><button onClick={()=>run(async()=>setMfa(await call('/auth/mfa/setup',{method:'POST'})))}>Set up TOTP</button>
      {mfa&&<p>Secret (shown once): <code>{mfa.secret}</code></p>}</section>
    {pid&&<><section><h2>Import inventory</h2><select value={fmt} onChange={e=>setFmt(e.target.value)}>{['cbom','sbom','spdx','scanner','tls','openssl_config'].map(f=><option key={f}>{f}</option>)}</select>
      <input type="file" onChange={e=>e.target.files?.[0]&&upload(e.target.files[0])}/></section>
    {assets&&<section><h2>Assets ({assets.assets.length})</h2><table><thead><tr><th>Name</th><th>Type</th><th>Purpose</th><th>Status / confidence</th></tr></thead><tbody>
      {assets.assets.slice(0,50).map((a:J)=><tr key={a.id}><td>{a.name||a.id}</td><td><span className="badge">{a.kind||a.type||''}</span></td><td>{a.purpose||''}</td><td>{a.status} ({a.confidence})</td></tr>)}</tbody></table></section>}
    {graph&&<section><h2>Dependency graph</h2><p>{graph.nodes?.length??0} nodes, {graph.edges?.length??0} edges, {graph.unknowns?.length??0} unknowns (shown, never hidden)</p><pre>{JSON.stringify(graph.unknowns??[],null,1)}</pre></section>}
    <section><h2>Crash-test jobs</h2><button onClick={()=>run(async()=>setJob(await call(`/projects/${pid}/jobs`,{method:'POST',body:JSON.stringify({type:'compat_suite',params:{}})})))}>Request compat suite</button>
      {job&&<span> {job.job_id} <span className="badge">{job.status}</span> <button className="alt" onClick={()=>run(async()=>{await call(`/projects/${pid}/jobs/${job.job_id}/approve`,{method:'POST'});setJob(await call(`/projects/${pid}/jobs/${job.job_id}`))})}>Approve (needs a different user)</button></span>}
      {job?.result&&<pre>{JSON.stringify(job.result,null,1)}</pre>}</section>
    <section><h2>Report</h2><button onClick={()=>run(async()=>setReport(await call(`/projects/${pid}/report`)))}>Generate</button>
      <button className="alt" onClick={()=>run(async()=>{const v=await call(`/projects/${pid}/audit/verify`);setMsg('Evidence chain: '+JSON.stringify(v))})}>Verify evidence chain</button>
      {report&&<pre>{JSON.stringify(report,null,1)}</pre>}</section></>}
  </main></>}
