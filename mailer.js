'use strict';
const {OAuth2Client}=require('google-auth-library');
function mailConfigured(){return ['GMAIL_CLIENT_ID','GMAIL_CLIENT_SECRET','GMAIL_REFRESH_TOKEN','GMAIL_SENDER_EMAIL'].every(k=>!!process.env[k]);}
async function sendAcceptance(to,link){
 if(!mailConfigured()||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(to)||/[\r\n]/.test(to))throw new Error('mailer unavailable');
 const from=process.env.GMAIL_SENDER_EMAIL;if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(from)||/[\r\n]/.test(from))throw new Error('invalid sender');
 const subject='=?UTF-8?B?'+Buffer.from('تأیید درخواست حساب دفتر وکالت').toString('base64')+'?=';
 const body='وکیل درخواست شما را تأیید کرده است. برای پذیرش و فعال‌سازی حساب، این پیوند را باز کنید و تأیید را بزنید. اعتبار پیوند ۲۴ ساعت است.\n\n'+link+'\n\nاگر این درخواست متعلق به شما نیست، ایمیل را نادیده بگیرید.';
 const raw=Buffer.from('From: '+from+'\r\nTo: '+to+'\r\nSubject: '+subject+'\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n'+Buffer.from(body).toString('base64').match(/.{1,76}/g).join('\r\n')).toString('base64url');
 const client=new OAuth2Client(process.env.GMAIL_CLIENT_ID,process.env.GMAIL_CLIENT_SECRET);client.setCredentials({refresh_token:process.env.GMAIL_REFRESH_TOKEN});
 await client.request({url:'https://gmail.googleapis.com/gmail/v1/users/me/messages/send',method:'POST',data:{raw},timeout:15000});
}
module.exports={sendAcceptance,mailConfigured};

