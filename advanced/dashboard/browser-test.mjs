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
 await page.getByLabel('Search findings').fill('MD5');
 assert.ok(await page.locator('tbody tr').count()>0);
 assert.ok((await page.locator('tbody tr').allTextContents()).every(x=>x.includes('MD5')));
 await page.getByLabel('Search findings').fill('');
 await page.getByRole('button',{name:'Light mode'}).click();
 assert.ok(await page.locator('main.light').count());
 assert.ok(await page.locator('svg[aria-label="Dependency graph"] path').count()>0);
 await page.locator('tbody select').first().selectOption('In review');
 assert.equal(await page.locator('tbody select').first().inputValue(),'In review');
 const dl=page.waitForEvent('download');await page.getByRole('button',{name:'CSV',exact:true}).click();assert.equal((await dl).suggestedFilename(),'findings.csv');
}finally{await browser.close()}
