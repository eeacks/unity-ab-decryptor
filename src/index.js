import { Router } from '@tsndr/cloudflare-worker-router'
import decrypt from './assetbundle';

const router = new Router()
router.cors()

function autoSelectStreamDownload(res)
{
	let text = null;
	try {
		const isAvatar = res.indexOf('avtr_') !== -1;
		const isWorld = res.indexOf('wrld_') !== -1;
		if(!isAvatar || !isWorld)
		{
			// i dont think need check bullshits, if any fail, then already returned before even here...
			//return new Response(null, { status: 400 });
		}

		text = Buffer.from(res).toString('latin1');

		const regexRules = [
			/avtr_[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}/gi, 
			/wrld_[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}/gi,
		];
		const typeInText = ['avatar', 'world', 'unknown'];
		const extension = ['vrca', 'vrcw', 'vrcb'];
		const idx = isAvatar ? 0 : (isWorld ? 1 : 2);
		if(idx === 2)
		{
			return new Response(res, { 
				status: 200,
				headers: {
					'Content-Type': 'application/octet-stream',
					'Content-Disposition': `attachment; filename="unnamed.vrcb"`
				}
			});
		}

		let matches = [...text.matchAll(regexRules[idx])];
		let found = matches.map(m => m[0]);
		let bundleName = 'unk';
		if(found.length > 0) // vrchat decryptor tho we write unity ab decrytor XDD
		{
			bundleName = found[0];
		}

		return new Response(res, { 
			status: 200,
			headers: {
				'Content-Type': 'application/octet-stream',
				'Content-Disposition': `attachment; filename="${bundleName}.${extension[idx]}"`
			}
		});
	}
	catch(e)
	{
		console.log(e);
		return new Response(res, { 
			status: 200,
			headers: {
				'Content-Type': 'application/octet-stream',
				'Content-Disposition': `attachment; filename="unnamed.vrcb"`
			}
		});
	}
	
	// are you sure?
	return new Response(null, { status: 400 });
}

router.post('/decrypt', async ({req, ctx}) => {

	const contentType = req.headers.get('content-type');
	if(!contentType || !contentType.includes('multipart/form-data'))
	{
		return new Response('Invalid form', { status: 400 });
	}

	try {
		const form = await req.formData();
		const file = form.get('file');
		const key = form.get('key');
		if(!file || !key)
			return new Response('Invalid form', { status: 400 });

		const keyBuf = Buffer.from(key, 'base64');
		if(keyBuf.length !== 32)
			return new Response('Invalid key', { status: 400 });

		if(typeof file.arrayBuffer !== 'function')
			return new Response('Invalid file', { status: 400 });

		const buffer = Buffer.from(new Uint8Array(await file.arrayBuffer()));
		if(buffer.length < 2048)
			return new Response('File too small', { status: 400 });

		const res = decrypt(buffer, keyBuf);
		if(!res)
			return new Response('Decryption error', { status: 400 });

		return autoSelectStreamDownload(res);
	}
	catch(e)
	{
		console.log(e);
		return new Response("Unknown error.", { 
			status: 500, 
			headers: {
			'Content-Type': 'text/plain'
			}
		});
	}

});


export default {
	async fetch(request, env, ctx) {
		return router.handle(request, env, ctx)
	},
};
