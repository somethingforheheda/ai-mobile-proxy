// Run with Playwright and Chromium: node --test tests/test_web_list.cjs
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const {chromium} = require('playwright');

test('request list keeps 40 recent calls and clears only this tab, including queued calls', async t=>{
  const browser=await chromium.launch({headless:true});
  t.after(()=>browser.close());
  const context=await browser.newContext({locale:'zh-CN'});
  const errors=[];
  context.on('page',p=>p.on('pageerror',e=>errors.push(e.message)));
  let latest=60;
  function flow(id) {
    const request={method:'POST',scheme:'https',host:'demo.test',port:443,path:id%2?'/search':'/list'};
    const response={kind:'json',body:{item:id}};
    return {id,started:'2026-01-01T09:00:00Z',method:'POST',host:request.host,path:request.path,
      session:'test',duration_ms:1000-id,status:200,device:'demo',action:'forward',
      data:JSON.stringify({request,response})};
  }
  let held=null;
  await context.route('**/*',async route=>{
    const url=new URL(route.request().url());
    if(url.pathname==='/api/flows'){
      const after=Number(url.searchParams.get('after'));
      const tail=Number(url.searchParams.get('tail'));
      const delta={oldest:1,latest,flows:[]};
      for(let n=Math.max(after,latest-tail)+1;n<=latest;n++)delta.flows.push(flow(n));
      if(tail && held){
        const pending=held;
        held=null;
        pending.arrived();
        await pending.ready;
      }
      return route.fulfill({json:delta});
    }
    const asset={'/':'live.html','/live.css':'live.css','/live.js':'live.js'}[url.pathname];
    return asset?route.fulfill({path:path.resolve(__dirname,'../src/appcap',asset)}):route.abort();
  });
  const page=await context.newPage();
  page.setDefaultTimeout(5000);
  const url='http://127.0.0.1:8765/';
  const ids=()=>page.locator('.flow').evaluateAll(rows=>rows.map(n=>Number(n.id.slice(4))));
  const clear=async()=>{
    await page.locator('.panelTitle #clear').click();
    await page.getByText('请求列表已清空',{exact:true}).waitFor();
    assert.equal(await page.locator('#panes .pane').count(),0);
    assert.equal(await page.locator('#count').textContent(),'0 / 40');
  };
  await page.goto(url);
  await page.waitForSelector('#row-60');
  assert.deepEqual(await ids(),Array.from({length:40},(_,i)=>60-i));
  await page.click('#row-21');
  await page.click('[data-sort=duration_ms]');
  latest++;
  await page.waitForSelector('#row-61');
  assert.deepEqual(await ids(),Array.from({length:40},(_,i)=>22+i));
  assert.equal(await page.locator('.selected').getAttribute('id'),'row-61');
  await page.goto(url+'#/search');
  await page.waitForSelector('#row-22',{state:'detached'});
  await page.selectOption('#method','POST');
  await page.click('#pause');
  latest=70;
  await clear();
  assert.equal(await page.locator('.clause input[type=search]').inputValue(),'/search');
  assert.equal(await page.locator('#method').inputValue(),'POST');
  assert.equal(await page.locator('#connection').textContent(),'已暂停');
  latest=72;
  await page.click('#pause');
  await page.waitForSelector('#row-71');
  assert.deepEqual(await ids(),[71]);
  await page.reload();
  await page.waitForSelector('#row-71');
  assert.deepEqual(await ids(),[71]);
  await page.click('#reset');
  assert.deepEqual(await ids(),[72,71]);
  const second=await context.newPage();
  await second.goto(url);
  await second.waitForSelector('#row-72');
  assert.equal(await second.locator('.flow').count(),40);
  await second.close();

  // A response already in flight when clearing must not reinsert old rows.
  let release,arrived;
  const waiting=new Promise(resolve=>{arrived=resolve;});
  held={arrived,ready:new Promise(resolve=>{release=resolve;})};
  latest=79;
  await waiting;
  await clear();
  latest=80;
  release();
  await page.waitForSelector('#row-80');
  assert.deepEqual(await ids(),[80]);
  assert.deepEqual(errors,[]);
});
