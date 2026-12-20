import {chromium} from 'playwright';
import assert from 'node:assert/strict';
const browser=await chromium.launch({headless:true});
try{
 const page=await browser.newPage();
 await page.goto('http://127.0.0.1:4173');
 await page.locator('tbody tr').first().waitFor();
 assert.ok(await page.locator('svg rect').count()>0);
 assert.match(await page.locator('main').innerText(),/TLS indicators/);
 assert.ok(await page.locator('tbody').innerText().then(s=>s.includes('MD5')));
}finally{await browser.close()}
