const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const {chromium} = require('playwright');

test('one click copies current cURL, with originals only in the before view', async t=>{
  const browser=await chromium.launch({headless:true});
  t.after(()=>browser.close());
  const page=await browser.newPage();
  page.setDefaultTimeout(5000);
  const errors=[], calls=[];
  page.on('pageerror',e=>errors.push(e.message));
  const rows=['disabled','blocked','oversize','cached','cached',undefined,'cached','cached'].map((status,i)=>{
    const request={method:'POST',host:'demo.test',path:'/catalog',port:443,scheme:'https'};
    return {...request,id:i+1,session:'123456abcdef',device:'test',action:'route',
      started:'2026-01-01T09:00:00Z',status:200,duration_ms:4,
      data:JSON.stringify({request,before_request:i===7?undefined:request,response:{kind:'json',body:{}},
        curl_status:status,test_account:true,curl_test_headers:i===3?2:0})};
  });
  let result=409;
  await page.route('**/*',route=>{
    const url=new URL(route.request().url());
    if(url.pathname==='/api/flows'){
      const after=Number(url.searchParams.get('after'));
      return route.fulfill({json:{oldest:1,latest:rows.length,flows:rows.filter(r=>r.id>after)}});
    }
    if(url.pathname.startsWith('/api/copy-curl/')){
      calls.push(url.pathname);
      return route.fulfill({status:result});
    }
    const asset={'/':'live.html','/live.js':'live.js','/live.css':'live.css'}[url.pathname];
    return asset?route.fulfill({path:path.resolve(__dirname,'../src/appcap',asset)}):route.abort();
  });
  await page.goto('http://127.0.0.1:8765/');
  const btn=page.locator('#copyCurl');
  const click=async label=>{
    await btn.click();
    await page.locator('#toast').filter({hasText:label}).waitFor();
    assert.equal(await page.locator('dialog').count(),0);
  };
  for(const [id,label] of [[1,'--local-curl'],[2,'已拦截'],[3,'容量上限']]){
    await page.click('#row-'+id);
    assert.match(await btn.getAttribute('class'),/unavailable/);
    await click(label);
  }
  assert.deepEqual(calls,[]);
  for(const [id,code,label] of [[4,409,'会话已结束'],[5,410,'已过期'],[6,409,'旧记录']]){
    result=code;
    await page.click('#row-'+id);
    if(id===4)assert.match(await btn.getAttribute('title'),/2 个/);
    await click(label);
    assert.equal(calls.at(-1),'/api/copy-curl/123456abcdef/'+id+'/current');
    await btn.click();
  }
  assert.equal(calls.length,3);
  result=204;
  await page.click('#row-7');
  await click('#7 改写后请求');
  await page.getByRole('button',{name:'改写前',exact:true}).click();
  assert.equal(await btn.textContent(),'复制原始 cURL');
  await click('#7 原始请求');
  await page.click('#split');
  await click('#7 改写后请求');
  await page.click('#split');
  await page.click('#row-8');
  assert.equal(await btn.textContent(),'复制为 cURL');
  await click('#8 请求');
  assert.deepEqual(calls.slice(3),['7/current','7/original','7/current','8/current']
    .map(tail=>'/api/copy-curl/123456abcdef/'+tail));
  assert.deepEqual(errors,[]);
});
