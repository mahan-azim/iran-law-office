'use strict';
const {S3Client,ListObjectsV2Command}=require('@aws-sdk/client-s3');
async function checkBucket(){
 const keys=['AWS_ENDPOINT_URL','AWS_S3_BUCKET_NAME','AWS_ACCESS_KEY_ID','AWS_SECRET_ACCESS_KEY','AWS_DEFAULT_REGION'];
 if(!keys.every(k=>process.env[k])){console.warn('LAW_BUCKET_NOT_CONFIGURED');return false;}
 const endpoint=new URL(process.env.AWS_ENDPOINT_URL);
 if(endpoint.protocol!=='https:')throw new Error('insecure storage endpoint');
 const s3=new S3Client({endpoint:endpoint.href,region:process.env.AWS_DEFAULT_REGION,forcePathStyle:false,maxAttempts:1,credentials:{accessKeyId:process.env.AWS_ACCESS_KEY_ID,secretAccessKey:process.env.AWS_SECRET_ACCESS_KEY}});
 try{
  await s3.send(new ListObjectsV2Command({Bucket:process.env.AWS_S3_BUCKET_NAME,MaxKeys:1}),{abortSignal:AbortSignal.timeout(10000)});
  console.log('LAW_BUCKET_READ_READY');return true;
 }catch{console.warn('LAW_BUCKET_READ_CHECK_FAILED');return false;}finally{s3.destroy();}
}
module.exports={checkBucket};

