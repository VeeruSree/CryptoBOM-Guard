import React,{useState,useEffect,useRef} from 'react';
import {createRoot} from 'react-dom/client';
import * as d3 from 'd3';
function App(){
 const [data,setData]=useState(null),[error,setError]=useState('');const chart=useRef();
 useEffect(()=>{fetch('./unified.json').then(r=>{if(!r.ok)throw Error('Report unavailable');return r.json()}).then(setData).catch(e=>setError(e.message))},[]);
 useEffect(()=>{if(!data)return;const counts=d3.rollups(data.findings,v=>v.length,d=>d.algorithm);const svg=d3.select(chart.current);svg.selectAll('*').remove();svg.attr('viewBox','0 0 640 '+Math.max(50,counts.length*30));const scale=d3.scaleLinear().domain([0,d3.max(counts,d=>d[1])||1]).range([0,400]);counts.forEach(([name,n],i)=>{svg.append('text').attr('x',0).attr('y',i*30+18).text(name);svg.append('rect').attr('x',130).attr('y',i*30).attr('width',scale(n)).attr('height',22).attr('fill','#2563eb');svg.append('text').attr('x',140+scale(n)).attr('y',i*30+18).text(n)})},[data]);
 return <main style={{maxWidth:960,margin:'auto',padding:24,fontFamily:'system-ui'}}><h1>CryptoBOM Guard | Advanced evidence</h1>{error&&<p>{error}</p>}{data&&<><p>{data.findings.length} findings · {data.tls_evidence.length} TLS indicators</p><svg ref={chart} role="img" aria-label="Algorithm counts" style={{width:'100%'}}/><table cellPadding="8"><thead><tr><th>Asset</th><th>Algorithm</th><th>Risk</th><th>Evidence</th></tr></thead><tbody>{data.findings.map((r,i)=><tr key={i}><td>{r.file}:{r.line}</td><td>{r.algorithm}</td><td>{r.risk}</td><td>{r.sources.join(', ')}</td></tr>)}</tbody></table></>}</main>
}createRoot(document.getElementById('root')).render(<App/>);
