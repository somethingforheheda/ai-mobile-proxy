// Optional browser regression with synthetic responses only.
// Run with Playwright and Chromium available: node --test tests/test_web_frames.cjs
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const {chromium} = require('playwright');

test('SSE response scopes, timing, search, copy, split view and errors', async t => {
  const browser = await chromium.launch({headless:true});
  t.after(()=>browser.close());
  const page = await browser.newPage({viewport:{width:1440,height:900}, locale:'zh-CN'});
  page.setDefaultTimeout(5000);
  const errors = [];
  page.on('pageerror',error=>errors.push(error.message));
  await page.addInitScript(()=>{
    Object.defineProperty(navigator,'clipboard',{value:{writeText:value=>{window.copied=value;}}});
  });
  const frames = [
    {at_ms:305,parts:2,data:{complete:false,data:[{id:1},{id:2}]}},
    {at_ms:852,parts:1,data:{complete:true,data:[{id:2},{id:3}],facets:{type:'image'}}},
  ];
  const footer = {error_code:0,trace_id:123};
  const events = [115,200,305,810,852].map(at_ms=>({at_ms}));
  const sse = {first_event_ms:115,first_frame_ms:305,total_ms:886,events,frames,footer};
  function flow(id,stream) {
    const request = {method:'POST',scheme:'https',host:'api.example.test',path:'/api/search',port:443};
    const response = stream ? {kind:'sse'} : {kind:'json',body:{ok:true}};
    return {id,started:'2026-01-01T09:00:00Z',method:'POST',host:request.host,path:request.path,
      session:'fake',duration_ms:886,status:200,device:'test',action:'forward',
      data:JSON.stringify({request,response,sse:stream})};
  }
  const many = Array.from({length:80},(_,i)=>({at_ms:5*i,parts:1,data:{i}}));
  const rows = [
    flow(1), flow(2,{events:[],frames:[],incomplete:true}),
    flow(3,{events,frames:[frames[0],{at_ms:902,parts:1,error:'invalid_json'}]}),
    flow(4,{events,frames:many}), flow(5,sse),
  ];
  const example=JSON.parse(rows[4].data);
  Object.assign(example,{test_account:true,error_fields:['result']});
  example.sse.footer.result=17;
  footer.result=17;
  rows[4].action='route';
  rows[4].rule='lab';
  rows[4].data=JSON.stringify(example);
  await page.route('**/*',route=>{
    const url = new URL(route.request().url());
    if(url.pathname==='/api/flows'){
      const after = Number(url.searchParams.get('after'));
      return route.fulfill({json:{oldest:1,latest:rows.length,flows:rows.filter(r=>r.id>after)}});
    }
    const asset = {'/':'live.html','/live.css':'live.css','/live.js':'live.js'}[url.pathname];
    return asset ? route.fulfill({path:path.resolve(__dirname,'../src/appcap',asset)}) : route.abort();
  });
  await page.goto('http://127.0.0.1:8765/');
  const btn = key=>page.locator('[data-frame="'+key+'"]');
  const jump = page.getByLabel('选择业务帧');
  async function copy() {
    await page.getByTitle('复制完整内容').last().click();
    return JSON.parse(await page.evaluate(()=>window.copied));
  }
  await page.click('#row-5');
  assert.match(await page.locator('#route').textContent(),/测试账号/);
  assert.match(await page.locator('#notice').textContent(),/业务码 17/);
  assert.deepEqual(await copy(),frames.map(f=>f.data));
  await btn(0).click();
  assert.deepEqual(await copy(),frames[0].data);
  assert.match(await btn(0).textContent(),/305 ms/);
  await page.fill('.controls input','facets');
  await page.waitForSelector('.counter:text-is("0/0")');
  assert.match(await btn(0).textContent(),/0 处/);
  assert.match(await btn(1).textContent(),/1 处/);
  await btn(1).click();
  assert.deepEqual(await copy(),frames[1].data);
  assert.equal(await page.locator('mark.current').textContent(),'facets');
  await page.click('#split');
  assert.deepEqual(await copy(),frames[1].data);
  assert.equal(await page.locator('.pane:last-child input').inputValue(),'facets');
  await page.click('#split');
  await btn('joined').click();
  assert.match(await btn(1).textContent(),/0 处/);
  assert.deepEqual(await copy(),[{id:1},{id:2},{id:2},{id:3}]);
  await btn('all').click();
  assert.deepEqual(await copy(),frames.map(f=>f.data));
  await jump.selectOption('events');
  assert.deepEqual(await copy(),events);
  await jump.selectOption('footer');
  assert.deepEqual(await copy(),footer);
  await page.click('#tabs button:has-text("SSE")');
  await btn('all').click();
  assert.deepEqual(await copy(),sse);
  await btn(0).click();
  assert.deepEqual(await copy(),frames[0]);
  await page.click('#tabs button:has-text("响应")');
  await page.click('#row-4');
  await jump.selectOption('79');
  assert.deepEqual(await copy(),{i:79});
  await page.click('#split');
  await page.waitForFunction(()=>{
    const tab=document.querySelector('[data-frame="79"]').getBoundingClientRect();
    const rail=document.querySelector('.frameRail').getBoundingClientRect();
    return tab.right<=rail.right+1 && tab.left>=rail.left-1;
  });
  await page.click('#split');
  assert.equal(await btn('joined').count(),0);
  await page.click('#row-3');
  assert.doesNotMatch(await page.locator('#notice').textContent(),/end_marker/);
  assert.equal(await btn('joined').count(),0);
  assert.deepEqual(await copy(),[frames[0].data,{error:'invalid_json'}]);
  await btn(1).click();
  assert.deepEqual(await copy(),{error:'invalid_json'});
  await page.click('#row-2');
  assert.deepEqual(await copy(),[]);
  assert.equal(await btn(0).count(),0);
  await page.click('#row-1');
  assert.equal(await page.locator('.frameButton').count(),0);
  assert.deepEqual(await copy(),{ok:true});

  // A response with over 6,000 formatted lines uses the chunked viewer.
  const large=flow(6);
  const details=JSON.parse(large.data);
  const items=Array.from({length:2400},(_,id)=>({id,title:id===2399?'last-item':'item'}));
  details.response.body={items};
  large.data=JSON.stringify(details);
  rows.push(large);
  await page.click('#row-6');
  assert.ok(await page.locator('.code .chunk').count()>1);
  await page.fill('.controls input','last-item');
  assert.equal(await page.locator('mark.current').textContent(),'last-item');
  assert.deepEqual(await copy(),{items});
  const fragments=Array.from({length:20},(_,i)=>({at_ms:i,parts:1,error:'invalid_json'}));
  const messages=fragments.map(({at_ms})=>({at_ms,end:false}));
  rows.push(flow(7,{events:messages,frames:fragments,capture_stopped:'capture_bytes'}));
  await page.click('#row-7');
  const warning=await page.locator('#notice').textContent();
  assert.match(warning,/capture_bytes.*重启代理/);
  assert.match(warning,/sse\.end_marker/);
  assert.deepEqual(await copy(),fragments.map(()=>({error:'invalid_json'})));
  rows.push(flow(8,{...sse,auto_framed:true,footer:{error_code:0}}));
  await page.click('#row-8');
  assert.match(await page.locator('#meta').textContent(),/自动拼帧/);
  assert.equal(await page.locator('#notice').isVisible(),false);
  assert.deepEqual(await copy(),frames.map(f=>f.data));
  assert.deepEqual(errors,[]);
});
