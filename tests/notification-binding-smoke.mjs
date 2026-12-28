import assert from 'node:assert/strict';
import {vaultNotifications} from '../src/vault-notifications.js';

const profileId=crypto.randomUUID(),deviceId=crypto.randomUUID();
const credentials={accessKey:'fixture',secretKey:'fixture',region:'q-world-1'};
let record;
const cache={read:async()=>record,write:async value=>{record=value;}};

async function unlock(missing) {
  const calls=[];
  const controller=new AbortController();
  const channel=vaultNotifications({credentials,profileId,deviceId,cache,signal:controller.signal,
    async request(req) {
      const action=req.headers.get('x-amz-target')?.split('.').pop() || new URLSearchParams(await req.text()).get('Action');
      calls.push(action);
      if(action===missing){
        missing=null;
        return new Response('{"__type":"AWS.SimpleQueueService.NonExistentQueue"}',{status:400});
      }
      const replies={CreateTopic:'<TopicArn>topic</TopicArn>',CreateQueue:'{"QueueUrl":"queue"}',
        GetQueueAttributes:'{"Attributes":{"QueueArn":"queue-arn"}}',SetQueueAttributes:'{}',
        Subscribe:'<SubscriptionArn>subscription</SubscriptionArn>',GetSubscriptionAttributes:'<ok/>',
        ReceiveMessage:'{"Messages":[{"ReceiptHandle":"message"}]}',DeleteMessage:'{}'};
      assert.ok(Object.hasOwn(replies,action));
      if(action==='DeleteMessage')controller.abort();
      return new Response(replies[action]);
    }});
  await channel.listen(async()=>{});
  return calls;
}
const fresh=await unlock();
assert.ok(fresh.includes('Subscribe'));
assert.deepEqual(await unlock(),['GetSubscriptionAttributes','ReceiveMessage','DeleteMessage']);
for(const missing of ['ReceiveMessage','GetSubscriptionAttributes']){
  const calls=await unlock(missing);
  assert.equal(calls.filter(action=>action==='Subscribe').length,1);
  assert.equal(calls.at(-1),'DeleteMessage');
}
console.log('PASS: cached notification binding survives unlock and repairs missing resources.');
