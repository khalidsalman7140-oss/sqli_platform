// Backend Node.js example, NOT a place to expose secret keys in public frontend code.
// Node 18+ provides fetch; set DETECTOR_URL and API_KEY in environment variables.
const url = process.env.DETECTOR_URL || 'http://127.0.0.1:8000';
const headers = {'Content-Type': 'application/json'};
if(process.env.API_KEY) headers['X-API-Key'] = process.env.API_KEY;
fetch(url + '/api/analyze', {method:'POST', headers,
  body:JSON.stringify({mode:'json',content:JSON.stringify({search:'wireless headphones',page:1})})})
.then(async r => { if(!r.ok) throw new Error(await r.text()); return r.json(); })
.then(result => console.log(JSON.stringify(result,null,2)))
.catch(error => {console.error(error.message); process.exitCode=1;});
