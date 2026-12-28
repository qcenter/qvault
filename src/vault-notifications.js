import {AwsClient} from 'aws4fetch';
import {NOTIFY_HOSTS} from './notify-check.js';

export function vaultNotifications({credentials,profileId,deviceId,signal,cache,request=fetch}) {
  const name = 'qvault-' + profileId;
  async function send(service, action, params) {
    signal.throwIfAborted();
    const sns = service === 'sns';
    const headers = sns ? {'Content-Type':'application/x-www-form-urlencoded'} :
      {'Content-Type':'application/x-amz-json-1.0','X-Amz-Target':'AmazonSQS.' + action};
    const body = sns ? new URLSearchParams({Action:action,Version:'2010-03-31',...params}).toString() : JSON.stringify(params);
    const client = new AwsClient({accessKeyId:credentials.accessKey,secretAccessKey:credentials.secretKey,region:credentials.region,service});
    const signed = await client.sign(NOTIFY_HOSTS[service],{method:'POST',headers,body,aws:{allHeaders:true}});
    const response = await request(signed,{signal:AbortSignal.any([signal,AbortSignal.timeout(30000)])});
    const text = await response.text();
    if (!response.ok) {
      let code = text.match(/<Code>([^<]+)<\/Code>/)?.[1];
      try {const detail=JSON.parse(text);code=detail.__type || detail.code || detail.Code || code;} catch {}
      const missing = response.status===404 || /(?:^|[#.:])(NonExistentQueue|QueueDoesNotExist|NotFound|NotFoundException)$/.test(code || '');
      throw Object.assign(Error('Vault notification HTTP ' + response.status),{missing});
    }
    return sns ? text : JSON.parse(text || '{}');
  }
  const queueName = name+'-'+deviceId.replaceAll('-','');
  let topic, binding, topicRequest;
  const scope = async () => {
    const bytes = new TextEncoder().encode(JSON.stringify([profileId,deviceId,credentials.region,credentials.accessKey]));
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256',bytes));
    return Array.from(digest,b=>b.toString(16).padStart(2,'0')).join('');
  };
  const restored = (async()=>{
    if (!cache) return;
    const saved = await cache.read();
    if (saved?.scope === await scope() && typeof saved.queue==='string' && saved.queue &&
        typeof saved.topic==='string' && saved.topic && typeof saved.subscription==='string' && saved.subscription) {
      binding=saved;
      topic=saved.topic;
    }
  })().catch(()=>{});
  async function topicArn() {
    await restored;
    if (topic) return topic;
    if (!topicRequest) topicRequest = send('sns','CreateTopic',{Name:name}).then(xml=>{
      topic=xml.match(/<TopicArn>([^<]+)<\/TopicArn>/)?.[1];
      if (!topic) throw Error('Missing notification topic');
      return topic;
    }).finally(()=>{topicRequest=undefined;});
    return topicRequest;
  }
  async function forget(){
    binding=undefined;
    topic=undefined;
    if(cache) await cache.write(null).catch(()=>{});
  }
  return {
    async publish() {
      const notify=async()=>send('sns','Publish',{TopicArn:await topicArn(),Message:'vault-changed'});
      try {await notify();} catch(error) {
        if (!error.missing) throw error;
        await forget();
        await notify();
      }
    },
    async listen(refresh,onReady=()=>{}) {
      await restored;
      let ready=false;
      let checkedAt=0;
      let backoff = 1000;
      let lastRefresh = 0;
      while (!signal.aborted) {
        try {
          if (!binding) {
            const arn = await topicArn();
            const {QueueUrl} = await send('sqs','CreateQueue',{QueueName:queueName});
            const {Attributes} = await send('sqs','GetQueueAttributes',{QueueUrl,AttributeNames:['QueueArn']});
            const policy = {Version:'2012-10-17',Statement:[{Effect:'Allow',Principal:{Service:'sns.amazonaws.com'},Action:'sqs:SendMessage',Resource:Attributes.QueueArn,Condition:{ArnEquals:{'aws:SourceArn':arn}}}]};
            await send('sqs','SetQueueAttributes',{QueueUrl,Attributes:{Policy:JSON.stringify(policy)}});
            const reply=await send('sns','Subscribe',{TopicArn:arn,Protocol:'sqs',Endpoint:Attributes.QueueArn,ReturnSubscriptionArn:'true'});
            const subscription=reply.match(/<SubscriptionArn>([^<]+)<\/SubscriptionArn>/)?.[1];
            binding={scope:await scope(),topic:arn,queue:QueueUrl,subscription};
            if(cache && subscription) await cache.write(binding).catch(()=>{});
            checkedAt=Date.now();
          }
          if (cache && binding.subscription && Date.now()-checkedAt>=3600000) {
            // A queue can still receive successfully after someone removes its subscription.
            try {await send('sns','GetSubscriptionAttributes',{SubscriptionArn:binding.subscription});}
            catch(error){if(error.missing)throw error;}
            checkedAt=Date.now();
          }
          const queue=binding.queue;
          if (!ready) {
            await refresh();
            lastRefresh = Date.now();
            ready=true;
            onReady(true);
          }
          const {Messages=[]} = await send('sqs','ReceiveMessage',{QueueUrl:queue,WaitTimeSeconds:15,MaxNumberOfMessages:10});
          if (Messages.length || Date.now() - lastRefresh >= 60000) {
            await refresh();
            lastRefresh = Date.now();
          }
          for (const m of Messages) await send('sqs','DeleteMessage',{QueueUrl:queue,ReceiptHandle:m.ReceiptHandle});
          backoff = 1000;
        } catch(error) {
          ready=false;
          onReady(false);
          if (signal.aborted) break;
          if(error.missing) await forget();
          await new Promise(resolve => {
            const finish = () => {clearTimeout(timer);signal.removeEventListener('abort',finish);resolve();};
            const timer = setTimeout(finish,backoff);
            signal.addEventListener('abort',finish,{once:true});
          });
          backoff = Math.min(60000,backoff*2);

        }
      }
    }
  };
}
