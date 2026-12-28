import {AwsClient} from 'aws4fetch';
import {NOTIFY_HOSTS} from './notify-check.js';

export function vaultNotifications({credentials,profileId,deviceId,signal,request=fetch}) {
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
    if (!response.ok) throw Error('Vault notification HTTP ' + response.status);
    const text = await response.text();
    return sns ? text : JSON.parse(text || '{}');
  }
  let topic;
  async function topicArn() {
    if (!topic) {
      const xml = await send('sns','CreateTopic',{Name:name});
      topic = xml.match(/<TopicArn>([^<]+)<\/TopicArn>/)?.[1];
      if (!topic) throw Error('Missing notification topic');
    }
    return topic;
  }
  return {
    async publish() {
      await send('sns','Publish',{TopicArn:await topicArn(),Message:'vault-changed'});
    },
    async listen(refresh,onReady=()=>{}) {
      let queue;
      let backoff = 1000;
      let lastRefresh = 0;
      while (!signal.aborted) {
        try {
          if (!queue) {
            const arn = await topicArn();
            const {QueueUrl} = await send('sqs','CreateQueue',{QueueName:name+'-'+deviceId.replaceAll('-','')});
            const {Attributes} = await send('sqs','GetQueueAttributes',{QueueUrl,AttributeNames:['QueueArn']});
            const policy = {Version:'2012-10-17',Statement:[{Effect:'Allow',Principal:{Service:'sns.amazonaws.com'},Action:'sqs:SendMessage',Resource:Attributes.QueueArn,Condition:{ArnEquals:{'aws:SourceArn':arn}}}]};
            await send('sqs','SetQueueAttributes',{QueueUrl,Attributes:{Policy:JSON.stringify(policy)}});
            await send('sns','Subscribe',{TopicArn:arn,Protocol:'sqs',Endpoint:Attributes.QueueArn});
            await refresh();
            lastRefresh = Date.now();
            queue = QueueUrl;
            onReady(true);
          }
          const {Messages=[]} = await send('sqs','ReceiveMessage',{QueueUrl:queue,WaitTimeSeconds:15,MaxNumberOfMessages:10});
          if (Messages.length || Date.now() - lastRefresh >= 60000) {
            await refresh();
            lastRefresh = Date.now();
          }
          for (const m of Messages) await send('sqs','DeleteMessage',{QueueUrl:queue,ReceiptHandle:m.ReceiptHandle});
          backoff = 1000;
        } catch {
          onReady(false);
          if (signal.aborted) break;
          await new Promise(resolve => {
            const finish = () => {clearTimeout(timer);signal.removeEventListener('abort',finish);resolve();};
            const timer = setTimeout(finish,backoff);
            signal.addEventListener('abort',finish,{once:true});
          });
          backoff = Math.min(60000,backoff*2);
          queue = undefined;
        }
      }
    }
  };
}
