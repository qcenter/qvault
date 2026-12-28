// node_modules/aws4fetch/dist/aws4fetch.esm.mjs
var encoder = new TextEncoder();
var HOST_SERVICES = {
  appstream2: "appstream",
  cloudhsmv2: "cloudhsm",
  email: "ses",
  marketplace: "aws-marketplace",
  mobile: "AWSMobileHubService",
  pinpoint: "mobiletargeting",
  queue: "sqs",
  "git-codecommit": "codecommit",
  "mturk-requester-sandbox": "mturk-requester",
  "personalize-runtime": "personalize"
};
var UNSIGNABLE_HEADERS = /* @__PURE__ */ new Set([
  "authorization",
  "content-type",
  "content-length",
  "user-agent",
  "presigned-expires",
  "expect",
  "x-amzn-trace-id",
  "range",
  "connection"
]);
var AwsClient = class {
  constructor({ accessKeyId, secretAccessKey, sessionToken, service, region, cache, retries, initRetryMs }) {
    if (accessKeyId == null) throw new TypeError("accessKeyId is a required option");
    if (secretAccessKey == null) throw new TypeError("secretAccessKey is a required option");
    this.accessKeyId = accessKeyId;
    this.secretAccessKey = secretAccessKey;
    this.sessionToken = sessionToken;
    this.service = service;
    this.region = region;
    this.cache = cache || /* @__PURE__ */ new Map();
    this.retries = retries != null ? retries : 10;
    this.initRetryMs = initRetryMs || 50;
  }
  async sign(input, init) {
    if (input instanceof Request) {
      const { method, url, headers, body } = input;
      init = Object.assign({ method, url, headers }, init);
      if (init.body == null && headers.has("Content-Type")) {
        init.body = body != null && headers.has("X-Amz-Content-Sha256") ? body : await input.clone().arrayBuffer();
      }
      input = url;
    }
    const signer = new AwsV4Signer(Object.assign({ url: input.toString() }, init, this, init && init.aws));
    const signed = Object.assign({}, init, await signer.sign());
    delete signed.aws;
    try {
      return new Request(signed.url.toString(), signed);
    } catch (e) {
      if (e instanceof TypeError) {
        return new Request(signed.url.toString(), Object.assign({ duplex: "half" }, signed));
      }
      throw e;
    }
  }
  async fetch(input, init) {
    for (let i = 0; i <= this.retries; i++) {
      const fetched = fetch(await this.sign(input, init));
      if (i === this.retries) {
        return fetched;
      }
      const res = await fetched;
      if (res.status < 500 && res.status !== 429) {
        return res;
      }
      await new Promise((resolve) => setTimeout(resolve, Math.random() * this.initRetryMs * Math.pow(2, i)));
    }
    throw new Error("An unknown error occurred, ensure retries is not negative");
  }
};
var AwsV4Signer = class {
  constructor({ method, url, headers, body, accessKeyId, secretAccessKey, sessionToken, service, region, cache, datetime, signQuery, appendSessionToken, allHeaders, singleEncode }) {
    if (url == null) throw new TypeError("url is a required option");
    if (accessKeyId == null) throw new TypeError("accessKeyId is a required option");
    if (secretAccessKey == null) throw new TypeError("secretAccessKey is a required option");
    this.method = method || (body ? "POST" : "GET");
    this.url = new URL(url);
    this.headers = new Headers(headers || {});
    this.body = body;
    this.accessKeyId = accessKeyId;
    this.secretAccessKey = secretAccessKey;
    this.sessionToken = sessionToken;
    let guessedService, guessedRegion;
    if (!service || !region) {
      [guessedService, guessedRegion] = guessServiceRegion(this.url, this.headers);
    }
    this.service = service || guessedService || "";
    this.region = region || guessedRegion || "us-east-1";
    this.cache = cache || /* @__PURE__ */ new Map();
    this.datetime = datetime || (/* @__PURE__ */ new Date()).toISOString().replace(/[:-]|\.\d{3}/g, "");
    this.signQuery = signQuery;
    this.appendSessionToken = appendSessionToken || this.service === "iotdevicegateway";
    this.headers.delete("Host");
    if (this.service === "s3" && !this.signQuery && !this.headers.has("X-Amz-Content-Sha256")) {
      this.headers.set("X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD");
    }
    const params = this.signQuery ? this.url.searchParams : this.headers;
    params.set("X-Amz-Date", this.datetime);
    if (this.sessionToken && !this.appendSessionToken) {
      params.set("X-Amz-Security-Token", this.sessionToken);
    }
    this.signableHeaders = ["host", ...this.headers.keys()].filter((header) => allHeaders || !UNSIGNABLE_HEADERS.has(header)).sort();
    this.signedHeaders = this.signableHeaders.join(";");
    this.canonicalHeaders = this.signableHeaders.map((header) => header + ":" + (header === "host" ? this.url.host : (this.headers.get(header) || "").replace(/\s+/g, " "))).join("\n");
    this.credentialString = [this.datetime.slice(0, 8), this.region, this.service, "aws4_request"].join("/");
    if (this.signQuery) {
      if (this.service === "s3" && !params.has("X-Amz-Expires")) {
        params.set("X-Amz-Expires", "86400");
      }
      params.set("X-Amz-Algorithm", "AWS4-HMAC-SHA256");
      params.set("X-Amz-Credential", this.accessKeyId + "/" + this.credentialString);
      params.set("X-Amz-SignedHeaders", this.signedHeaders);
    }
    if (this.service === "s3") {
      try {
        this.encodedPath = decodeURIComponent(this.url.pathname.replace(/\+/g, " "));
      } catch (e) {
        this.encodedPath = this.url.pathname;
      }
    } else {
      this.encodedPath = this.url.pathname.replace(/\/+/g, "/");
    }
    if (!singleEncode) {
      this.encodedPath = encodeURIComponent(this.encodedPath).replace(/%2F/g, "/");
    }
    this.encodedPath = encodeRfc3986(this.encodedPath);
    const seenKeys = /* @__PURE__ */ new Set();
    this.encodedSearch = [...this.url.searchParams].filter(([k]) => {
      if (!k) return false;
      if (this.service === "s3") {
        if (seenKeys.has(k)) return false;
        seenKeys.add(k);
      }
      return true;
    }).map((pair) => pair.map((p) => encodeRfc3986(encodeURIComponent(p)))).sort(([k1, v1], [k2, v2]) => k1 < k2 ? -1 : k1 > k2 ? 1 : v1 < v2 ? -1 : v1 > v2 ? 1 : 0).map((pair) => pair.join("=")).join("&");
  }
  async sign() {
    if (this.signQuery) {
      this.url.searchParams.set("X-Amz-Signature", await this.signature());
      if (this.sessionToken && this.appendSessionToken) {
        this.url.searchParams.set("X-Amz-Security-Token", this.sessionToken);
      }
    } else {
      this.headers.set("Authorization", await this.authHeader());
    }
    return {
      method: this.method,
      url: this.url,
      headers: this.headers,
      body: this.body
    };
  }
  async authHeader() {
    return [
      "AWS4-HMAC-SHA256 Credential=" + this.accessKeyId + "/" + this.credentialString,
      "SignedHeaders=" + this.signedHeaders,
      "Signature=" + await this.signature()
    ].join(", ");
  }
  async signature() {
    const date = this.datetime.slice(0, 8);
    const cacheKey = [this.secretAccessKey, date, this.region, this.service].join();
    let kCredentials = this.cache.get(cacheKey);
    if (!kCredentials) {
      const kDate = await hmac("AWS4" + this.secretAccessKey, date);
      const kRegion = await hmac(kDate, this.region);
      const kService = await hmac(kRegion, this.service);
      kCredentials = await hmac(kService, "aws4_request");
      this.cache.set(cacheKey, kCredentials);
    }
    return buf2hex(await hmac(kCredentials, await this.stringToSign()));
  }
  async stringToSign() {
    return [
      "AWS4-HMAC-SHA256",
      this.datetime,
      this.credentialString,
      buf2hex(await hash(await this.canonicalString()))
    ].join("\n");
  }
  async canonicalString() {
    return [
      this.method.toUpperCase(),
      this.encodedPath,
      this.encodedSearch,
      this.canonicalHeaders + "\n",
      this.signedHeaders,
      await this.hexBodyHash()
    ].join("\n");
  }
  async hexBodyHash() {
    let hashHeader = this.headers.get("X-Amz-Content-Sha256") || (this.service === "s3" && this.signQuery ? "UNSIGNED-PAYLOAD" : null);
    if (hashHeader == null) {
      if (this.body && typeof this.body !== "string" && !("byteLength" in this.body)) {
        throw new Error("body must be a string, ArrayBuffer or ArrayBufferView, unless you include the X-Amz-Content-Sha256 header");
      }
      hashHeader = buf2hex(await hash(this.body || ""));
    }
    return hashHeader;
  }
};
async function hmac(key, string) {
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    typeof key === "string" ? encoder.encode(key) : key,
    { name: "HMAC", hash: { name: "SHA-256" } },
    false,
    ["sign"]
  );
  return crypto.subtle.sign("HMAC", cryptoKey, encoder.encode(string));
}
async function hash(content) {
  return crypto.subtle.digest("SHA-256", typeof content === "string" ? encoder.encode(content) : content);
}
var HEX_CHARS = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f"];
function buf2hex(arrayBuffer) {
  const buffer = new Uint8Array(arrayBuffer);
  let out = "";
  for (let idx = 0; idx < buffer.length; idx++) {
    const n = buffer[idx];
    out += HEX_CHARS[n >>> 4 & 15];
    out += HEX_CHARS[n & 15];
  }
  return out;
}
function encodeRfc3986(urlEncodedStr) {
  return urlEncodedStr.replace(/[!'()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
}
function guessServiceRegion(url, headers) {
  const { hostname, pathname } = url;
  if (hostname.endsWith(".on.aws")) {
    const match2 = hostname.match(/^[^.]{1,63}\.lambda-url\.([^.]{1,63})\.on\.aws$/);
    return match2 != null ? ["lambda", match2[1] || ""] : ["", ""];
  }
  if (hostname.endsWith(".r2.cloudflarestorage.com")) {
    return ["s3", "auto"];
  }
  if (hostname.endsWith(".backblazeb2.com")) {
    const match2 = hostname.match(/^(?:[^.]{1,63}\.)?s3\.([^.]{1,63})\.backblazeb2\.com$/);
    return match2 != null ? ["s3", match2[1] || ""] : ["", ""];
  }
  const match = hostname.replace("dualstack.", "").match(/([^.]{1,63})\.(?:([^.]{0,63})\.)?amazonaws\.com(?:\.cn)?$/);
  let service = match && match[1] || "";
  let region = match && match[2];
  if (region === "us-gov") {
    region = "us-gov-west-1";
  } else if (region === "s3" || region === "s3-accelerate") {
    region = "us-east-1";
    service = "s3";
  } else if (service === "iot") {
    if (hostname.startsWith("iot.")) {
      service = "execute-api";
    } else if (hostname.startsWith("data.jobs.iot.")) {
      service = "iot-jobs-data";
    } else {
      service = pathname === "/mqtt" ? "iotdevicegateway" : "iotdata";
    }
  } else if (service === "autoscaling") {
    const targetPrefix = (headers.get("X-Amz-Target") || "").split(".")[0];
    if (targetPrefix === "AnyScaleFrontendService") {
      service = "application-autoscaling";
    } else if (targetPrefix === "AnyScaleScalingPlannerFrontendService") {
      service = "autoscaling-plans";
    }
  } else if (region == null && service.startsWith("s3-")) {
    region = service.slice(3).replace(/^fips-|^external-1/, "");
    service = "s3";
  } else if (service.endsWith("-fips")) {
    service = service.slice(0, -5);
  } else if (region && /-\d$/.test(service) && !/-\d$/.test(region)) {
    [service, region] = [region, service];
  }
  return [HOST_SERVICES[service] || service, region || ""];
}

// src/notify-check.js
var NOTIFY_HOSTS = { sns: "https://qping.quilibrium.com/", sqs: "https://qq.quilibrium.com/" };

// src/vault-notifications.js
function vaultNotifications({ credentials, profileId, deviceId, signal, cache, request = fetch }) {
  const name = "qvault-" + profileId;
  async function send(service, action, params) {
    signal.throwIfAborted();
    const sns = service === "sns";
    const headers = sns ? { "Content-Type": "application/x-www-form-urlencoded" } : { "Content-Type": "application/x-amz-json-1.0", "X-Amz-Target": "AmazonSQS." + action };
    const body = sns ? new URLSearchParams({ Action: action, Version: "2010-03-31", ...params }).toString() : JSON.stringify(params);
    const client2 = new AwsClient({ accessKeyId: credentials.accessKey, secretAccessKey: credentials.secretKey, region: credentials.region, service });
    const signed = await client2.sign(NOTIFY_HOSTS[service], { method: "POST", headers, body, aws: { allHeaders: true } });
    const response = await request(signed, { signal: AbortSignal.any([signal, AbortSignal.timeout(3e4)]) });
    const text = await response.text();
    if (!response.ok) {
      let code = text.match(/<Code>([^<]+)<\/Code>/)?.[1];
      try {
        const detail = JSON.parse(text);
        code = detail.__type || detail.code || detail.Code || code;
      } catch {
      }
      const missing = response.status === 404 || /(?:^|[#.:])(NonExistentQueue|QueueDoesNotExist|NotFound|NotFoundException)$/.test(code || "");
      throw Object.assign(Error("Vault notification HTTP " + response.status), { missing });
    }
    return sns ? text : JSON.parse(text || "{}");
  }
  const queueName = name + "-" + deviceId.replaceAll("-", "");
  let topic, binding, topicRequest;
  const scope = async () => {
    const bytes = new TextEncoder().encode(JSON.stringify([profileId, deviceId, credentials.region, credentials.accessKey]));
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
    return Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
  };
  const restored = (async () => {
    if (!cache) return;
    const saved = await cache.read();
    if (saved?.scope === await scope() && typeof saved.queue === "string" && saved.queue && typeof saved.topic === "string" && saved.topic && typeof saved.subscription === "string" && saved.subscription) {
      binding = saved;
      topic = saved.topic;
    }
  })().catch(() => {
  });
  async function topicArn() {
    await restored;
    if (topic) return topic;
    if (!topicRequest) topicRequest = send("sns", "CreateTopic", { Name: name }).then((xml) => {
      topic = xml.match(/<TopicArn>([^<]+)<\/TopicArn>/)?.[1];
      if (!topic) throw Error("Missing notification topic");
      return topic;
    }).finally(() => {
      topicRequest = void 0;
    });
    return topicRequest;
  }
  async function forget() {
    binding = void 0;
    topic = void 0;
    if (cache) await cache.write(null).catch(() => {
    });
  }
  return {
    async publish() {
      const notify = async () => send("sns", "Publish", { TopicArn: await topicArn(), Message: "vault-changed" });
      try {
        await notify();
      } catch (error) {
        if (!error.missing) throw error;
        await forget();
        await notify();
      }
    },
    async listen(refresh, onReady = () => {
    }) {
      await restored;
      let ready = false;
      let checkedAt = 0;
      let backoff = 1e3;
      let lastRefresh = 0;
      while (!signal.aborted) {
        try {
          if (!binding) {
            const arn = await topicArn();
            const { QueueUrl } = await send("sqs", "CreateQueue", { QueueName: queueName });
            const { Attributes } = await send("sqs", "GetQueueAttributes", { QueueUrl, AttributeNames: ["QueueArn"] });
            const policy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Principal: { Service: "sns.amazonaws.com" }, Action: "sqs:SendMessage", Resource: Attributes.QueueArn, Condition: { ArnEquals: { "aws:SourceArn": arn } } }] };
            await send("sqs", "SetQueueAttributes", { QueueUrl, Attributes: { Policy: JSON.stringify(policy) } });
            const reply = await send("sns", "Subscribe", { TopicArn: arn, Protocol: "sqs", Endpoint: Attributes.QueueArn, ReturnSubscriptionArn: "true" });
            const subscription = reply.match(/<SubscriptionArn>([^<]+)<\/SubscriptionArn>/)?.[1];
            binding = { scope: await scope(), topic: arn, queue: QueueUrl, subscription };
            if (cache && subscription) await cache.write(binding).catch(() => {
            });
            checkedAt = Date.now();
          }
          if (cache && binding.subscription && Date.now() - checkedAt >= 36e5) {
            try {
              await send("sns", "GetSubscriptionAttributes", { SubscriptionArn: binding.subscription });
            } catch (error) {
              if (error.missing) throw error;
            }
            checkedAt = Date.now();
          }
          const queue = binding.queue;
          if (!ready) {
            await refresh();
            lastRefresh = Date.now();
            ready = true;
            onReady(true);
          }
          const { Messages = [] } = await send("sqs", "ReceiveMessage", { QueueUrl: queue, WaitTimeSeconds: 15, MaxNumberOfMessages: 10 });
          if (Messages.length || Date.now() - lastRefresh >= 6e4) {
            await refresh();
            lastRefresh = Date.now();
          }
          for (const m of Messages) await send("sqs", "DeleteMessage", { QueueUrl: queue, ReceiptHandle: m.ReceiptHandle });
          backoff = 1e3;
        } catch (error) {
          ready = false;
          onReady(false);
          if (signal.aborted) break;
          if (error.missing) await forget();
          await new Promise((resolve) => {
            const finish = () => {
              clearTimeout(timer);
              signal.removeEventListener("abort", finish);
              resolve();
            };
            const timer = setTimeout(finish, backoff);
            signal.addEventListener("abort", finish, { once: true });
          });
          backoff = Math.min(6e4, backoff * 2);
        }
      }
    }
  };
}

// fill-form.js
async function fillForm(origin, user, password, expectedMode, targeted = false) {
  try {
    if (location.origin !== origin || window !== window.top) throw Error("The website changed.");
    const visible = (e) => !e.disabled && !e.readOnly && e.getClientRects().length > 0 && getComputedStyle(e).visibility === "visible";
    const target = targeted ? globalThis.__qvaultInlineTarget : null;
    if (targeted && (!target || !target.isConnected || !visible(target))) throw Error("The selected input changed. Click the input again.");
    const root = target?.form || document;
    const fields2 = [...root.querySelectorAll("input[type=password]")].filter(visible);
    const single = fields2.length > 1 && target?.type === "password" && fields2.includes(target);
    if (fields2.length > 1 && !single) throw Error("This form has several password fields, so it looks like a sign-up or change-password form. Click the password field you want filled, or use Generate a password.");
    const p = single ? target : fields2[0], mode = p ? "password" : "username";
    if (expectedMode && expectedMode !== mode) throw Error("The form changed. Click Fill again.");
    const candidates = [...(p?.form || document).querySelectorAll("input")].filter((e) => visible(e) && ["text", "email"].includes(e.type));
    let users = candidates.filter((e) => e.autocomplete === "username");
    if (!users.length) users = candidates.filter((e) => e.type === "email" || e.autocomplete === "email");
    if (!users.length) {
      const normal = (value) => String(value || "").toLowerCase().normalize("NFD").replace(/[^\p{L}\p{N}]/gu, "");
      const words = new Set(
        /*field-words*/
        ["email", "e mail", "emailaddress", "mail", "username", "user name", "userid", "user id", "login", "loginid", "login id", "loginname", "useremail", "loginemail", "loginusername", "benutzername", "nutzername", "anmeldename", "benutzerkennung", "e mail adresse", "nom d utilisateur", "identifiant", "adresse e mail", "adresse email", "adresse mail", "courriel", "adresse courriel", "adresse \xE9lectronique", "usuario", "nombre de usuario", "correo", "correo electr\xF3nico", "direcci\xF3n de correo", "direcci\xF3n de correo electr\xF3nico", "nome de usu\xE1rio", "utilizador", "nome de utilizador", "endere\xE7o de e mail", "endere\xE7o de email", "correio eletr\xF3nico", "correio eletr\xF4nico", "nome utente", "utente", "indirizzo email", "indirizzo e mail", "posta elettronica", "gebruikersnaam", "e mailadres", "nazwa u\u017Cytkownika", "adres e mail", "adres email", "u\u017Eivatelsk\xE9 jm\xE9no", "e mailov\xE1 adresa", "pou\u017E\xEDvate\u013Esk\xE9 meno", "felhaszn\xE1l\xF3n\xE9v", "e mail c\xEDm", "nume de utilizator", "utilizator", "adres\u0103 de e mail", "anv\xE4ndarnamn", "e post", "e postadress", "brukernavn", "e postadresse", "brugernavn", "k\xE4ytt\xE4j\xE4tunnus", "k\xE4ytt\xE4j\xE4nimi", "s\xE4hk\xF6posti", "s\xE4hk\xF6postiosoite", "kullan\u0131c\u0131 ad\u0131", "kullanici adi", "e posta", "e posta adresi", "\u0438\u043C\u044F \u043F\u043E\u043B\u044C\u0437\u043E\u0432\u0430\u0442\u0435\u043B\u044F", "\u043B\u043E\u0433\u0438\u043D", "\u044D\u043B\u0435\u043A\u0442\u0440\u043E\u043D\u043D\u0430\u044F \u043F\u043E\u0447\u0442\u0430", "\u0430\u0434\u0440\u0435\u0441 \u044D\u043B\u0435\u043A\u0442\u0440\u043E\u043D\u043D\u043E\u0439 \u043F\u043E\u0447\u0442\u044B", "\u043F\u043E\u0447\u0442\u0430", "\u0456\u043C \u044F \u043A\u043E\u0440\u0438\u0441\u0442\u0443\u0432\u0430\u0447\u0430", "\u043B\u043E\u0433\u0456\u043D", "\u0435\u043B\u0435\u043A\u0442\u0440\u043E\u043D\u043D\u0430 \u043F\u043E\u0448\u0442\u0430", "\u0430\u0434\u0440\u0435\u0441\u0430 \u0435\u043B\u0435\u043A\u0442\u0440\u043E\u043D\u043D\u043E\u0457 \u043F\u043E\u0448\u0442\u0438", "\u03CC\u03BD\u03BF\u03BC\u03B1 \u03C7\u03C1\u03AE\u03C3\u03C4\u03B7", "\u03B7\u03BB\u03B5\u03BA\u03C4\u03C1\u03BF\u03BD\u03B9\u03BA\u03CC \u03C4\u03B1\u03C7\u03C5\u03B4\u03C1\u03BF\u03BC\u03B5\u03AF\u03BF", "\u03B4\u03B9\u03B5\u03CD\u03B8\u03C5\u03BD\u03C3\u03B7 email", "\u30E6\u30FC\u30B6\u30FC\u540D", "\u30E6\u30FC\u30B6\u30FCid", "\u30E1\u30FC\u30EB\u30A2\u30C9\u30EC\u30B9", "\u30ED\u30B0\u30A4\u30F3id", "\u30E1\u30FC\u30EB", "\u7528\u6237\u540D", "\u8D26\u53F7", "\u90AE\u7BB1", "\u7535\u5B50\u90AE\u4EF6", "\u7535\u5B50\u90AE\u7BB1", "\u90AE\u7BB1\u5730\u5740", "\u7528\u6236\u540D", "\u5E33\u865F", "\u96FB\u5B50\u90F5\u4EF6", "\u96FB\u5B50\u4FE1\u7BB1", "\uC544\uC774\uB514", "\uC0AC\uC6A9\uC790 \uC774\uB984", "\uC774\uBA54\uC77C", "\uC774\uBA54\uC77C \uC8FC\uC18C", "\u0627\u0633\u0645 \u0627\u0644\u0645\u0633\u062A\u062E\u062F\u0645", "\u0627\u0644\u0628\u0631\u064A\u062F \u0627\u0644\u0625\u0644\u0643\u062A\u0631\u0648\u0646\u064A", "\u0627\u0644\u0628\u0631\u064A\u062F \u0627\u0644\u0627\u0644\u0643\u062A\u0631\u0648\u0646\u064A", "\u05E9\u05DD \u05DE\u05E9\u05EA\u05DE\u05E9", "\u05D3\u05D5\u05D0\u05E8 \u05D0\u05DC\u05E7\u05D8\u05E8\u05D5\u05E0\u05D9", "\u05D0\u05D9\u05DE\u05D9\u05D9\u05DC", "\u0909\u092A\u092F\u094B\u0917\u0915\u0930\u094D\u0924\u093E \u0928\u093E\u092E", "\u0908\u092E\u0947\u0932", "nama pengguna", "surel", "alamat email", "t\xEAn \u0111\u0103ng nh\u1EADp", "t\xEAn ng\u01B0\u1EDDi d\xF9ng", "\u0E0A\u0E37\u0E48\u0E2D\u0E1C\u0E39\u0E49\u0E43\u0E0A\u0E49", "\u0E2D\u0E35\u0E40\u0E21\u0E25"].map(normal)
      );
      users = candidates.filter((e) => [e.name, e.id].some((v) => words.has(normal(v))) || [...e.labels || []].some((label) => words.has(normal(label.textContent))));
    }
    if (!users.length && p) users = candidates;
    if (target && target.type !== "password") users = [target];
    if (single) users = [];
    if (users.length > 1 || !p && users.length !== 1) throw Error("No clear email or username input found. Open the login form. Iframes are not supported.");
    const username = users[0] || null, form = p ? p.form : username.form;
    if (p && !form) throw Error("This password input has no supported form.");
    if (form) {
      if (typeof form.action !== "string" || typeof form.target !== "string") throw Error("This form cannot be verified. Type the login yourself.");
      if (new URL(form.action, location.href).origin !== origin || form.target && form.target !== "_self") throw Error("The form submits to another website or window.");
      for (const b of document.querySelectorAll("[formaction],[formtarget]")) {
        if (b.form !== form) continue;
        if (b.hasAttribute("formaction") && new URL(b.formAction, location.href).origin !== origin || b.formTarget && b.formTarget !== "_self") throw Error("The form submits to another website or window.");
      }
    }
    if (expectedMode === "probe" || user === null) return { ok: true, mode };
    if (username && (typeof user !== "string" || !user)) throw Error("This entry has no username or email.");
    if (p && (typeof password !== "string" || !password)) throw Error("This entry has no password.");
    const set = (e, v) => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(e, v);
      e.dispatchEvent(new Event("input", { bubbles: true }));
      e.dispatchEvent(new Event("change", { bubbles: true }));
    };
    if (username) set(username, user);
    if (p) set(p, password);
    await new Promise((resolve) => setTimeout(resolve, 200));
    if (location.origin !== origin || username && (!username.isConnected || !visible(username) || username.value !== user) || p && (!p.isConnected || !visible(p) || p.value !== password)) throw Error("The page did not retain the filled values.");
    return { ok: true, mode };
  } catch (e) {
    return { ok: false, error: e.message || "Filling failed." };
  }
}

// browser-broker.js
function createBroker(api, vault) {
  const popupUrl = api.runtime.getURL("popup.html");
  async function page(sourceTab = null) {
    const tab = sourceTab === null ? (await api.tabs.query({ active: true, currentWindow: true }))[0] : await api.tabs.get(sourceTab);
    if (sourceTab !== null && tab?.active !== true) throw Error("The source website is no longer active. Reopen QVault from its input.");
    if (!tab?.id) throw Error("No active website");
    const url = new URL(tab.url);
    if (url.protocol !== "https:") throw Error("Open an HTTPS website");
    return { tab, origin: url.origin, sourceTab };
  }
  async function samePage(context) {
    const current = await page(context.sourceTab);
    if (current.tab.id !== context.tab.id || current.origin !== context.origin || context.documentId && current.tab.url !== context.tab.url) throw Error("The active website changed");
    return current;
  }
  const result = (rows) => {
    const main = rows?.find((r) => r.frameId === 0);
    if (main?.result?.ok !== true) throw Error(main?.result?.error || "The browser did not confirm filling");
    return { ok: true, mode: main.result.mode };
  };
  async function fill(context, id, targeted, secret = null) {
    const target = context.documentId ? { tabId: context.tab.id, documentIds: [context.documentId] } : { tabId: context.tab.id, frameIds: [0] };
    const inject = (args) => api.scripting.executeScript({ target, world: "ISOLATED", func: fillForm, args });
    const probe = result(await inject([context.origin, null, null, null, targeted]));
    const entry = probe.mode === "username" ? (await vault({ action: "list", origin: context.origin })).find((e) => e.id === id) : await vault({ action: "get", origin: context.origin, id, ...secret || {} });
    if (!entry) throw Error("Entry not found for this website");
    if (probe.mode === "password" && entry.needsPasskey === true) return { needsPasskey: true };
    await samePage(context);
    return result(await inject([context.origin, entry.username, probe.mode === "password" ? entry.password : null, probe.mode, targeted]));
  }
  async function enableInline() {
    const ids = (await api.scripting.getRegisteredContentScripts()).map((s) => s.id);
    if (ids.includes("qvault-browser-inline")) await api.scripting.unregisterContentScripts({ ids: ["qvault-browser-inline"] });
    let allowed = false;
    try {
      allowed = await api.permissions?.contains?.({ origins: ["https://*/*"] }) === true;
    } catch {
    }
    const registered = ids.includes("qvault-inline");
    if (allowed && !registered) await api.scripting.registerContentScripts([{ id: "qvault-inline", matches: ["https://*/*"], js: ["inline.js"], runAt: "document_idle", allFrames: false, persistAcrossSessions: true }]);
    if (!allowed && registered) await api.scripting.unregisterContentScripts({ ids: ["qvault-inline"] });
    return allowed;
  }
  function popupSource(sender) {
    if (sender.id !== api.runtime.id) return void 0;
    let u, expected;
    try {
      u = new URL(sender.url);
      expected = new URL(popupUrl);
    } catch {
      return void 0;
    }
    if (u.protocol !== expected.protocol || u.host !== expected.host || u.pathname !== expected.pathname) return void 0;
    const raw = u.searchParams.get("sourceTab");
    if (raw === null) return null;
    if (!/^[0-9]{1,12}$/.test(raw) || !Number.isSafeInteger(Number(raw)) || Number(raw) < 1) throw Error("Invalid source website");
    return Number(raw);
  }
  async function openPage(url, sourceTab) {
    const options = { url };
    if (sourceTab !== null) {
      const tab = await api.tabs.get(sourceTab);
      if (Number.isInteger(tab.windowId)) options.windowId = tab.windowId;
    }
    await api.tabs.create(options);
    return true;
  }
  const iconSet = (name) => Object.fromEntries([16, 32, 48, 128].map((size) => [size, "assets/icons/" + name + "-" + size + ".png"]));
  async function showLock(unlocked, saved = true) {
    try {
      await api.action?.setBadgeText?.({ text: "" });
      await api.action?.setIcon?.({ path: iconSet(unlocked && saved !== false ? "icon" : "locked") });
      await api.action?.setTitle?.({ title: saved === false ? "QVault: not set up" : unlocked ? "QVault: unlocked" : "QVault: locked" });
    } catch {
    }
  }
  const unlockUrl = api.runtime.getURL("unlock.html");
  const managerUrl = api.runtime.getURL("recovery.html");
  function managerSource(sender) {
    if (sender.id !== api.runtime.id) return false;
    let u, expected;
    try {
      u = new URL(sender.url);
      expected = new URL(managerUrl);
    } catch {
      return false;
    }
    return u.protocol === expected.protocol && u.host === expected.host && u.pathname === expected.pathname;
  }
  function unlockSource(sender) {
    if (sender.id !== api.runtime.id) return false;
    let u, expected;
    try {
      u = new URL(sender.url);
      expected = new URL(unlockUrl);
    } catch {
      return false;
    }
    return u.protocol === expected.protocol && u.host === expected.host && u.pathname === expected.pathname;
  }
  async function unlockWindow(m) {
    if (m.action === "status") return vault({ action: "status" });
    if (m.action === "copied") return vault({ action: "copied" });
    if (m.action === "fill-protected") {
      if (typeof m.id !== "string" || !/^[A-Za-z0-9-]{1,64}$/.test(m.id) || !Number.isSafeInteger(m.tab) || m.tab < 1) throw Error("Invalid entry to fill");
      const secret = typeof m.prf === "string" ? { prf: m.prf } : typeof m.recoveryKey === "string" && m.recoveryKey ? { recoveryKey: m.recoveryKey } : null;
      if (!secret) throw Error("Confirm with your passkey or recovery key");
      const context = await page(m.tab);
      if (m.origin !== context.origin) throw Error("The website changed. Nothing was filled.");
      const r = await fill(context, m.id, false, secret);
      if (r.needsPasskey === true) throw Error("The protected password could not be opened.");
      return r;
    }
    if (m.action === "unlock") return vault({ action: "unlock", prf: typeof m.prf === "string" ? m.prf : void 0, recoveryKey: typeof m.recoveryKey === "string" ? m.recoveryKey : void 0 });
    if (m.action === "reveal") {
      let origin = null;
      try {
        origin = new URL(m.origin);
      } catch {
      }
      if (!origin || origin.protocol !== "https:" || origin.origin !== m.origin) throw Error("An exact HTTPS website is required");
      return vault({ action: "reveal", id: m.id, origin: m.origin, prf: typeof m.prf === "string" ? m.prf : void 0, recoveryKey: typeof m.recoveryKey === "string" ? m.recoveryKey : void 0 });
    }
    throw Error("This request is not allowed from the unlock window");
  }
  const editorFlags = (m) => m.action === "get" ? { forEdit: true } : m.action === "put" && m.hiddenPassword === true ? { hiddenPassword: true } : {};
  async function createWindow(options) {
    try {
      return await api.windows.create(options);
    } catch (e) {
      if (options.left === void 0 && options.top === void 0) throw e;
      const { left, top, ...plain2 } = options;
      return api.windows.create(plain2);
    }
  }
  async function openUnlock(query2, sourceTab) {
    if (!api.windows?.create) throw Error("This browser cannot open the QVault unlock window");
    const options = { url: unlockUrl + query2, type: "popup", width: unlockUrl.startsWith("moz-extension:") ? 360 : 400, height: 520, focused: true };
    try {
      const source = sourceTab !== null && api.windows.get ? await api.windows.get((await api.tabs.get(sourceTab)).windowId) : await api.windows.getLastFocused?.();
      if (source && [source.left, source.top, source.width, source.height].every(Number.isFinite)) {
        options.height = Math.min(520, Math.max(320, source.height - 100));
        options.left = Math.round(source.left + Math.max(0, source.width - options.width - 16));
        options.top = Math.round(source.top + Math.max(0, Math.min(88, source.height - options.height - 16)));
      }
    } catch {
    }
    if (unlockUrl.startsWith("moz-extension:") && Number.isInteger(options.left)) {
      options.url += "#" + new URLSearchParams({ left: options.left, top: options.top });
    }
    await createWindow(options);
    return true;
  }
  async function fillOrAsk(context, id, targeted) {
    const r = await fill(context, id, targeted);
    if (r.needsPasskey !== true) return r;
    await openUnlock("?" + new URLSearchParams({ fill: id, origin: context.origin, tab: String(context.tab.id) }).toString(), context.tab.id);
    return { opened: "unlock" };
  }
  async function popup(m, sourceTab) {
    if (m.action === "open-unlock") {
      let query2 = "";
      if (m.reveal) {
        const r = m.reveal;
        let origin = null;
        try {
          origin = new URL(r.origin);
        } catch {
        }
        if (typeof r.id !== "string" || !/^[A-Za-z0-9-]{1,64}$/.test(r.id) || !origin || origin.protocol !== "https:" || origin.origin !== r.origin) throw Error("Invalid entry to show");
        query2 = "?" + new URLSearchParams({ reveal: r.id, origin: r.origin }).toString();
      }
      return openUnlock(query2, sourceTab);
    }
    if (m.action === "unlock") throw Error("Unlock from the QVault unlock window");
    if (m.action === "set-lock-minutes") return vault({ action: "set-lock-minutes", minutes: m.minutes });
    if (m.action === "set-generator") return vault({ action: "set-generator", options: m.options });
    if (m.action === "select-profile") {
      const answer = await vault({ action: "select-profile", id: typeof m.id === "string" ? m.id : void 0 });
      if (typeof answer?.unlocked === "boolean") await showLock(answer.unlocked, answer.saved);
      return answer;
    }
    if (m.action === "copied") return vault({ action: "copied" });
    if (m.action === "set-clipboard-clear") return vault({ action: "set-clipboard-clear", value: m.value === true });
    if (m.action === "set-confirm-reveal") {
      const answer = await vault({ action: "set-confirm-reveal", value: m.value === true });
      if (typeof answer?.unlocked === "boolean") await showLock(answer.unlocked, answer.saved);
      return answer;
    }
    if (m.action === "reveal") throw Error("Show a password from the QVault unlock window");
    if (["status", "lock", "generate", "sync", "all-entries"].includes(m.action)) {
      const answer = await vault(m);
      if (typeof answer?.unlocked === "boolean") await showLock(answer.unlocked, answer.saved);
      return answer;
    }
    if (m.action === "open-site-access") {
      if (popupUrl.startsWith("safari-web-extension:")) throw Error("Open Safari Settings \u2192 Extensions \u2192 QVault to manage website access.");
      return openPage(popupUrl.startsWith("moz-extension:") ? "about:addons" : "chrome://extensions/?id=" + api.runtime.id, sourceTab);
    }
    if (m.action === "open-manager") {
      await vault({ action: "lock" });
      return openPage(api.runtime.getURL(m.section === "restore" ? "recovery.html" : "setup.html") + (m.section === "restore" ? "#restore" : ""), sourceTab);
    }
    if (m.action === "sync-inline") return enableInline();
    if (m.action === "enable-inline") {
      await enableInline();
      const context2 = await page(sourceTab);
      await api.scripting.executeScript({ target: { tabId: context2.tab.id, frameIds: [0] }, world: "ISOLATED", files: ["inline.js"] });
      return true;
    }
    if (m.scope === "all" && ["get", "put", "delete", "totp-code"].includes(m.action)) {
      const origin = new URL(m.origin);
      if (origin.protocol !== "https:" || origin.origin !== m.origin) throw Error("An exact HTTPS website is required");
      if (m.action === "totp-code") return vault({ action: "totp-code", origin: m.origin, id: m.id });
      return vault({ action: m.action, origin: m.origin, id: m.id, expectedVersion: m.expectedVersion, base: m.base, create: m.create, entry: m.entry, ...editorFlags(m) });
    }
    const context = await page(sourceTab);
    if (m.action === "page") {
      await api.scripting.executeScript({ target: { tabId: context.tab.id, frameIds: [0] }, world: "ISOLATED", files: ["inline.js"] });
      return { origin: context.origin };
    }
    if (m.origin !== context.origin) throw Error("The website changed. Reopen QVault.");
    if (m.action === "fill") return fillOrAsk(context, m.id, false);
    if (m.action === "totp-code") return vault({ action: "totp-code", origin: context.origin, id: m.id });
    if (m.action === "lookalike") return vault({ action: "lookalike", origin: context.origin });
    if (["list", "get", "put", "delete"].includes(m.action)) return vault({ action: m.action, origin: context.origin, id: m.id, passive: m.passive === true, expectedVersion: m.expectedVersion, ...m.action === "put" ? { entry: { title: m.entry?.title, username: m.entry?.username, password: m.entry?.password, ...typeof m.entry?.protect === "boolean" ? { protect: m.entry.protect } : {}, ...m.entry?.note !== void 0 ? { note: m.entry.note } : {}, ...m.entry?.totp !== void 0 ? { totp: m.entry.totp } : {} }, base: m.base, create: m.create } : {}, ...editorFlags(m) });
    throw Error("Unsupported popup request");
  }
  const hints = /* @__PURE__ */ new Map(), pending = /* @__PURE__ */ new Map(), PENDING_MS = 12e4, waitingFor = (tabId, origin) => {
    const p = pending.get(tabId);
    if (!p) return null;
    if (p.origin !== origin || Date.now() - p.at > PENDING_MS) {
      pending.delete(tabId);
      return null;
    }
    return p;
  };
  async function manager(m) {
    if (m.action === "status") return vault({ action: "status" });
    if (m.action === "import") return vault({ action: "import", entries: Array.isArray(m.entries) ? m.entries : null });
    if (m.action === "export") return vault({ action: "export", prf: typeof m.prf === "string" ? m.prf : void 0, recoveryKey: typeof m.recoveryKey === "string" ? m.recoveryKey : void 0 });
    throw Error("This request is not allowed from this page");
  }
  async function smallWindow(context) {
    await samePage(context);
    if (!api.windows?.create) throw Error("Use the QVault toolbar icon; this browser cannot open a small QVault window");
    const options = { url: popupUrl + "?sourceTab=" + context.tab.id, type: "popup", width: 400, height: 640, focused: true };
    if (Number.isInteger(context.tab.windowId) && api.windows.get) {
      const source = await api.windows.get(context.tab.windowId);
      if ([source.left, source.top, source.width, source.height].every(Number.isFinite)) {
        options.width = 400;
        options.height = Math.min(640, Math.max(320, source.height - 100));
        options.left = Math.round(source.left + Math.max(0, source.width - options.width - 16));
        options.top = Math.round(source.top + Math.max(0, Math.min(88, source.height - options.height - 16)));
      }
    }
    await samePage(context);
    await createWindow(options);
    return { opened: "window" };
  }
  async function shortcut(command) {
    if (command !== "fill-login") return { opened: "none" };
    const state = await vault({ action: "status" });
    if (!state.saved) {
      await openPage(api.runtime.getURL("setup.html"), null);
      return { opened: "setup" };
    }
    if (!state.unlocked) {
      await popup({ action: "open-unlock" }, null);
      return { opened: "unlock" };
    }
    let context;
    try {
      context = await page();
    } catch {
      return { opened: "none" };
    }
    const list = await vault({ action: "list", origin: context.origin });
    if (list.length === 1) {
      try {
        const r = await fillOrAsk(context, list[0].id, false);
        return r.opened ? r : { filled: r.mode };
      } catch {
      }
    }
    return smallWindow(context);
  }
  async function inline(m, s) {
    if (s.id !== api.runtime.id || s.frameId !== 0 || !s.tab?.id || !s.documentId) throw Error("Invalid website request");
    const context = await page();
    if (context.tab.id !== s.tab.id || new URL(s.url).origin !== context.origin) throw Error("The website changed");
    context.documentId = s.documentId;
    if (m.action === "inline-list") {
      const state = await vault({ action: "status" });
      if (!state.saved) throw Error("QVault setup required on this device.");
      return vault({ action: "list", origin: context.origin });
    }
    if (m.action === "inline-lookalike") return vault({ action: "lookalike", origin: context.origin });
    if (m.action === "inline-fill") {
      if (typeof m.id !== "string" || m.id.length > 128) throw Error("Invalid entry");
      return fillOrAsk(context, m.id, true);
    }
    if (m.action === "inline-generate") return vault({ action: "generate" });
    if (m.action === "inline-save" || m.action === "inline-check") {
      if (typeof m.username !== "string" || typeof m.password !== "string" || !m.password || m.username.length > 4096 || m.password.length > 4096) throw Error("Invalid login to save");
      await samePage(context);
      return vault({ action: m.action === "inline-save" ? "save-login" : "check-login", origin: context.origin, username: m.username, password: m.password });
    }
    if (m.action === "inline-hint") {
      if (typeof m.username === "string" && m.username && m.username.length <= 4096) hints.set(s.tab.id, { origin: context.origin, username: m.username, at: Date.now() });
      return true;
    }
    if (m.action === "inline-pending") {
      pending.delete(s.tab.id);
      if (typeof m.username !== "string" || typeof m.password !== "string" || !m.password || m.username.length > 4096 || m.password.length > 4096) return false;
      const hint = hints.get(s.tab.id);
      const username = m.username || (hint && hint.origin === context.origin && Date.now() - hint.at <= PENDING_MS ? hint.username : "");
      let state;
      try {
        state = (await vault({ action: "check-login", origin: context.origin, username, password: m.password, passive: true })).state;
      } catch {
        return false;
      }
      if (state === "saved") return false;
      pending.set(s.tab.id, { origin: context.origin, username, password: m.password, state, at: Date.now() });
      return true;
    }
    if (m.action === "inline-pending-get") {
      const p = waitingFor(s.tab.id, context.origin);
      return p ? { state: p.state, username: p.username } : null;
    }
    if (m.action === "inline-pending-dismiss") {
      pending.delete(s.tab.id);
      hints.delete(s.tab.id);
      return true;
    }
    if (m.action === "inline-pending-save") {
      const p = waitingFor(s.tab.id, context.origin);
      if (!p) throw Error("Nothing to save any more. Use Save this login from the Q button.");
      pending.delete(s.tab.id);
      hints.delete(s.tab.id);
      await samePage(context);
      return vault({ action: "save-login", origin: p.origin, username: p.username, password: p.password });
    }
    if (m.action === "inline-popup") return smallWindow(context);
    throw Error("This website request is not allowed");
  }
  return { enableInline, showLock, shortcut, handle: (m, s) => {
    if (!m || typeof m.action !== "string") throw Error("Invalid request");
    const source = popupSource(s);
    if (source !== void 0) return popup(m, source);
    if (unlockSource(s)) return unlockWindow(m);
    if (managerSource(s)) return manager(m);
    return inline(m, s);
  } };
}

// src/storage-config.js
function validateStorageCredentials(value) {
  if (!value || typeof value.accessKey !== "string" || !value.accessKey || typeof value.secretKey !== "string" || !value.secretKey || typeof value.region !== "string" || !/^[-a-z0-9]{1,64}$/.test(value.region) || typeof value.bucket !== "string" || !/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(value.bucket)) throw Error("Invalid saved cloud storage settings");
  return value;
}
var storageCredentialsFor = (payload) => validateStorageCredentials(payload.storageCredentials || payload.credentials);

// src/profile-crypto.js
var FORMAT2 = "qvault-profile-v2";
var MAX = 4 * 1024 * 1024;
var encoder2 = new TextEncoder();
var decoder = new TextDecoder();
var toBase64 = (b) => {
  let s = "";
  for (const n of b) s += String.fromCharCode(n);
  return btoa(s);
};
function fromBase64(s, max = MAX) {
  if (typeof s !== "string" || s.length > max * 2 || !s.length || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) throw Error("Invalid encrypted profile");
  const b = Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  if (b.length > max) throw Error("Oversized encrypted profile");
  return b;
}
var isPasskeyProfile = (record) => record?.format === FORMAT2;
var sized = (value, size) => {
  try {
    return fromBase64(value, size).length === size;
  } catch {
    return false;
  }
};
function validateSlot(slot) {
  if (!slot || !["passkey", "recovery"].includes(slot.type) || !sized(slot.salt, 16) || !sized(slot.nonce, 12) || !sized(slot.wrapped, 48)) throw Error("Invalid encrypted profile");
  if (slot.type === "passkey") {
    let id;
    try {
      id = fromBase64(slot.credentialId, 1024);
    } catch {
      throw Error("Invalid encrypted profile");
    }
    if (!id.length || !sized(slot.prfSalt, 32)) throw Error("Invalid encrypted profile");
  }
}
function validateEnvelope(record) {
  if (isPasskeyProfile(record)) {
    if (!/^[a-f0-9-]{36}$/.test(record.profileId) || !/^[a-f0-9-]{36}$/.test(record.revision) || !Array.isArray(record.slots) || record.slots.length < 1 || record.slots.length > 8) throw Error("Unsupported encrypted profile");
    for (const slot of record.slots) validateSlot(slot);
    if (!record.slots.some((s) => s.type === "recovery")) throw Error("Invalid encrypted profile");
    if (fromBase64(record.nonce, 12).length !== 12 || fromBase64(record.ciphertext).length < 16) throw Error("Invalid encrypted profile");
    return record;
  }
  throw Error("Unsupported encrypted profile");
}
var ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
var NO_OPEN = "This passkey or recovery key does not open the saved vault";
function parseRecoveryKey(text) {
  if (typeof text !== "string") throw Error("Invalid recovery key");
  const clean2 = text.toUpperCase().replace(/[\s-]/g, "");
  if (!/^[A-Z2-7]{52}$/.test(clean2)) throw Error("Invalid recovery key");
  const out = new Uint8Array(32);
  let bits = 0, value = 0, index = 0;
  for (const c of clean2) {
    value = value << 5 | ALPHABET.indexOf(c);
    bits += 5;
    if (bits >= 8) {
      if (index < 32) out[index++] = value >>> bits - 8 & 255;
      bits -= 8;
    }
    value &= (1 << bits) - 1;
  }
  if (index !== 32 || value !== 0) {
    out.fill(0);
    throw Error("Invalid recovery key");
  }
  return out;
}
var slotAad = (profileId, slot) => encoder2.encode(JSON.stringify({ format: FORMAT2, purpose: "profile-key", profileId, type: slot.type, credentialId: slot.credentialId ?? null, prfSalt: slot.prfSalt ?? null }));
var aad2 = (record) => encoder2.encode(JSON.stringify({ format: FORMAT2, profileId: record.profileId, revision: record.revision }));
async function slotKey(secret, salt, type, usage) {
  const material = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info: encoder2.encode("qvault-profile-key/" + type) }, material, { name: "AES-GCM", length: 256 }, false, [usage]);
}
async function unwrapSlot(slot, secret, profileId) {
  const key = await slotKey(secret, fromBase64(slot.salt, 16), slot.type, "decrypt");
  const raw = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromBase64(slot.nonce, 12), additionalData: slotAad(profileId, slot) }, key, fromBase64(slot.wrapped, 48)));
  try {
    if (raw.length !== 32) throw Error();
    return await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
  } finally {
    raw.fill(0);
  }
}
async function profileKeyBytes(record, secret) {
  let bytes, type;
  if (secret?.prf instanceof Uint8Array && secret.prf.length >= 32) {
    bytes = secret.prf;
    type = "passkey";
  } else if (typeof secret?.recoveryKey === "string") {
    try {
      bytes = parseRecoveryKey(secret.recoveryKey);
    } catch {
      throw Error(NO_OPEN);
    }
    type = "recovery";
  } else throw Error(NO_OPEN);
  try {
    for (const slot of record.slots.filter((s) => s.type === type)) {
      try {
        const key = await slotKey(bytes, fromBase64(slot.salt, 16), slot.type, "decrypt");
        const raw = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromBase64(slot.nonce, 12), additionalData: slotAad(record.profileId, slot) }, key, fromBase64(slot.wrapped, 48)));
        if (raw.length === 32) return raw;
        raw.fill(0);
      } catch {
      }
    }
  } finally {
    if (type === "recovery") bytes.fill(0);
  }
  throw Error(NO_OPEN);
}
async function sealPasskeyProfile(payload, handle) {
  const record = { format: FORMAT2, profileId: handle.profileId, revision: crypto.randomUUID(), slots: handle.slots, nonce: toBase64(crypto.getRandomValues(new Uint8Array(12))) };
  const bytes = encoder2.encode(JSON.stringify(payload));
  if (bytes.length > MAX - 16) {
    bytes.fill(0);
    throw Error("Profile is too large");
  }
  try {
    record.ciphertext = toBase64(new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: fromBase64(record.nonce), additionalData: aad2(record) }, handle.key, bytes)));
    return record;
  } finally {
    bytes.fill(0);
  }
}
async function openPasskeyProfile(record, secret) {
  let bytes = null, type;
  if (secret?.prf instanceof Uint8Array && secret.prf.length >= 32) {
    bytes = secret.prf;
    type = "passkey";
  } else if (typeof secret?.recoveryKey === "string") {
    try {
      bytes = parseRecoveryKey(secret.recoveryKey);
    } catch {
      throw Error(NO_OPEN);
    }
    type = "recovery";
  } else throw Error(NO_OPEN);
  let key = null;
  try {
    for (const slot of record.slots.filter((s) => s.type === type)) {
      try {
        key = await unwrapSlot(slot, bytes, record.profileId);
        break;
      } catch {
      }
    }
  } finally {
    if (type === "recovery") bytes.fill(0);
  }
  if (!key) throw Error(NO_OPEN);
  let plain2;
  try {
    plain2 = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromBase64(record.nonce), additionalData: aad2(record) }, key, fromBase64(record.ciphertext)));
    return { payload: JSON.parse(decoder.decode(plain2)), handle: { format: FORMAT2, key, profileId: record.profileId, slots: record.slots } };
  } catch {
    throw Error(NO_OPEN);
  } finally {
    plain2?.fill(0);
  }
}
async function sealProfile(payload, handle) {
  if (handle?.format !== FORMAT2) throw Error("Unsupported profile key");
  return sealPasskeyProfile(payload, handle);
}
async function openProfile(record, secret) {
  validateEnvelope(record);
  return openPasskeyProfile(record, secret);
}

// src/password-generator.js
var KINDS = { lower: "abcdefghijklmnopqrstuvwxyz", upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ", digits: "0123456789", symbols: "!@#$%*-_" };
var NAMES = Object.keys(KINDS);
var GENERATOR_DEFAULT = Object.freeze({ length: 24, lower: true, upper: true, digits: true, symbols: true });
var GENERATOR_MIN = 8;
var GENERATOR_MAX = 64;
function generatorOptions(value) {
  if (value === void 0) return { ...GENERATOR_DEFAULT };
  if (!value || typeof value !== "object" || Array.isArray(value)) throw Error("Invalid password options");
  const out = { length: value.length ?? GENERATOR_DEFAULT.length };
  if (!Number.isInteger(out.length) || out.length < GENERATOR_MIN || out.length > GENERATOR_MAX) throw Error("Invalid password options");
  for (const name of NAMES) {
    const v = value[name] ?? GENERATOR_DEFAULT[name];
    if (typeof v !== "boolean") throw Error("Invalid password options");
    out[name] = v;
  }
  if (!NAMES.some((name) => out[name])) throw Error("Invalid password options");
  return out;
}
var alphabetOf = (o) => NAMES.filter((name) => o[name]).map((name) => KINDS[name]).join("");
function generatePassword(options) {
  const o = typeof options === "number" ? (() => {
    if (!Number.isInteger(options) || options < 16 || options > 128) throw Error("Invalid password length");
    return { ...GENERATOR_DEFAULT, length: options };
  })() : generatorOptions(options);
  const alphabet = alphabetOf(o), limit = 256 - 256 % alphabet.length, chosen = NAMES.filter((name) => o[name]);
  for (; ; ) {
    let password = "";
    while (password.length < o.length) {
      const bytes = crypto.getRandomValues(new Uint8Array(64));
      for (const b of bytes) if (b < limit && password.length < o.length) password += alphabet[b % alphabet.length];
      bytes.fill(0);
    }
    if (chosen.every((name) => [...password].some((c) => KINDS[name].includes(c)))) return password;
  }
}

// src/profile-store.js
var DB = "qvault-protected";
var STORE = "profiles";
var KEY = "active";
var LOCK_MINUTES = [1, 5, 15, 30];
var INDEX = "profiles-index";
var DEFAULT_ID = "default";
var DEFAULT_NAME = "Main";
var MAX_PROFILES = 8;
var SLOT_KEYS = [KEY, "device-id", "setup-storage", "snapshot-cache", "sync-capability", "notification-binding"];
var prefixOf = (id) => id === DEFAULT_ID ? "" : "p:" + id + ":";
function profileName(value) {
  const name = typeof value === "string" ? value.trim() : "";
  if (!name || name.length > 32 || !/^[\p{L}\p{N} ._-]+$/u.test(name)) throw Error("Enter a profile name: up to 32 letters, digits, spaces, dots, dashes or underscores.");
  return name;
}
function validIndex(v) {
  if (!v || typeof v.active !== "string" || !Array.isArray(v.profiles) || v.profiles.length < 1 || v.profiles.length > MAX_PROFILES) return null;
  const seen = /* @__PURE__ */ new Set();
  for (const p of v.profiles) {
    if (!p || typeof p.id !== "string" || !(p.id === DEFAULT_ID || /^[a-f0-9-]{36}$/.test(p.id)) || seen.has(p.id)) return null;
    try {
      profileName(p.name);
    } catch {
      return null;
    }
    seen.add(p.id);
  }
  return seen.has(v.active) ? { active: v.active, profiles: v.profiles.map((p) => ({ id: p.id, name: p.name })) } : null;
}
var ProfileStore = class {
  constructor(idb = globalThis.indexedDB) {
    this.idb = idb;
  }
  async db() {
    if (!this.idb) throw Error("Protected browser storage is unavailable");
    return new Promise((resolve, reject) => {
      const r = this.idb.open(DB, 1);
      r.onupgradeneeded = () => r.result.createObjectStore(STORE);
      r.onerror = () => reject(Error("Could not open protected browser storage"));
      r.onblocked = () => reject(Error("Close other QVault tabs before opening storage"));
      r.onsuccess = () => resolve(r.result);
    });
  }
  // ---- profiles
  async index() {
    return validIndex(await this.value(INDEX)) || { active: DEFAULT_ID, profiles: [{ id: DEFAULT_ID, name: DEFAULT_NAME }] };
  }
  async prefix() {
    return prefixOf((await this.index()).active);
  }
  async currentProfile() {
    const i = await this.index(), p = i.profiles.find((p2) => p2.id === i.active);
    return { id: p.id, name: p.name };
  }
  async listProfiles() {
    const i = await this.index(), db = await this.db();
    try {
      const saved = await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, "readonly"), store = tx.objectStore(STORE), out = /* @__PURE__ */ new Map();
        for (const p of i.profiles) {
          const r = store.get(prefixOf(p.id) + KEY);
          r.onsuccess = () => out.set(p.id, !!r.result);
        }
        tx.oncomplete = () => resolve(out);
        tx.onerror = () => reject(Error("Could not read the profiles"));
        tx.onabort = () => reject(Error("Profile list read aborted"));
      });
      return { active: i.active, profiles: i.profiles.map((p) => ({ id: p.id, name: p.name, saved: saved.get(p.id) === true })) };
    } finally {
      db.close();
    }
  }
  async addProfile(name) {
    const clean2 = profileName(name), i = await this.index();
    if (i.profiles.length >= MAX_PROFILES) throw Error("This browser holds at most " + MAX_PROFILES + " profiles.");
    if (i.profiles.some((p) => p.name.toLowerCase() === clean2.toLowerCase())) throw Error("There is already a profile with this name.");
    const profile = { id: crypto.randomUUID(), name: clean2 };
    await this.put(INDEX, { active: profile.id, profiles: [...i.profiles, profile] });
    return profile;
  }
  async selectProfile(id) {
    const i = await this.index();
    if (!i.profiles.some((p) => p.id === id)) throw Error("No such profile");
    await this.put(INDEX, { ...i, active: id });
  }
  async renameProfile(id, name) {
    const clean2 = profileName(name), i = await this.index();
    if (!i.profiles.some((p) => p.id === id)) throw Error("No such profile");
    if (i.profiles.some((p) => p.id !== id && p.name.toLowerCase() === clean2.toLowerCase())) throw Error("There is already a profile with this name.");
    await this.put(INDEX, { ...i, profiles: i.profiles.map((p) => p.id === id ? { id, name: clean2 } : p) });
  }
  // Only a profile without a vault can be removed (reset it first), and one profile always stays.
  async removeProfile(id) {
    const i = await this.index();
    if (!i.profiles.some((p) => p.id === id)) throw Error("No such profile");
    if (i.profiles.length < 2) throw Error("This is the only profile; it cannot be removed.");
    const db = await this.db();
    try {
      await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, "readwrite"), store = tx.objectStore(STORE), r = store.get(prefixOf(id) + KEY);
        let held = false;
        r.onsuccess = () => {
          if (r.result) {
            held = true;
            tx.abort();
            return;
          }
          for (const k of SLOT_KEYS) store.delete(prefixOf(id) + k);
          const profiles = i.profiles.filter((p) => p.id !== id);
          store.put({ active: i.active === id ? profiles[0].id : i.active, profiles }, INDEX);
        };
        tx.oncomplete = resolve;
        tx.onabort = () => reject(Error(held ? "This profile still has a vault. Reset it on the Backup & restore page first." : "Profile removal aborted"));
        tx.onerror = () => reject(Error("Could not remove the profile"));
      });
    } finally {
      db.close();
    }
  }
  // ---- the selected profile
  async getDeviceId() {
    const P = await this.prefix();
    const db = await this.db();
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, "readwrite"), store = tx.objectStore(STORE), r = store.get(P + "device-id");
        let value;
        r.onsuccess = () => {
          value = r.result;
          if (!value) {
            value = crypto.randomUUID();
            store.put(value, P + "device-id");
          }
        };
        tx.oncomplete = () => resolve(value);
        tx.onerror = () => reject(Error("Could not read device identity"));
        tx.onabort = () => reject(Error("Device identity read aborted"));
      });
    } finally {
      db.close();
    }
  }
  async read() {
    const P = await this.prefix(), db = await this.db();
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, "readonly"), r = tx.objectStore(STORE).get(P + KEY);
        let value = null;
        r.onsuccess = () => {
          value = r.result ?? null;
        };
        tx.oncomplete = () => resolve(value);
        tx.onerror = () => reject(Error("Could not read protected profile"));
        tx.onabort = () => reject(Error("Profile read aborted"));
      });
    } finally {
      db.close();
    }
  }
  async save(record, expectedRevision = null) {
    validateEnvelope(record);
    const P = await this.prefix(), db = await this.db();
    try {
      await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, "readwrite"), store = tx.objectStore(STORE), r = store.get(P + KEY);
        let conflict = false;
        r.onsuccess = () => {
          const current = r.result;
          if ((current?.revision ?? null) !== expectedRevision) {
            conflict = true;
            tx.abort();
            return;
          }
          store.put(record, P + KEY);
          store.delete(P + "setup-storage");
        };
        tx.oncomplete = resolve;
        tx.onabort = () => reject(Error(conflict ? "Profile changed in another tab; lock and unlock before saving" : "Profile save aborted"));
        tx.onerror = () => reject(Error("Could not save protected profile"));
      });
    } finally {
      db.close();
    }
  }
  // Small device-local helpers. The snapshot copy is the same ciphertext as the cloud object; the capability record holds no secret.
  // A key that belongs to a profile is read and written for the selected profile; everything else is shared by the browser.
  async value(key) {
    if (SLOT_KEYS.includes(key)) key = await this.prefix() + key;
    const db = await this.db();
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, "readonly"), r = tx.objectStore(STORE).get(key);
        let result = null;
        r.onsuccess = () => result = r.result ?? null;
        tx.oncomplete = () => resolve(result);
        tx.onerror = () => reject(Error("Could not read local data"));
        tx.onabort = () => reject(Error("Local data read aborted"));
      });
    } finally {
      db.close();
    }
  }
  async put(key, value) {
    if (SLOT_KEYS.includes(key)) key = await this.prefix() + key;
    const db = await this.db();
    try {
      await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, "readwrite");
        tx.objectStore(STORE).put(value, key);
        tx.oncomplete = resolve;
        tx.onerror = () => reject(Error("Could not save local data"));
        tx.onabort = () => reject(Error("Local data save aborted"));
      });
    } finally {
      db.close();
    }
  }
  async readSnapshotCache(object) {
    const entry = await this.value("snapshot-cache");
    return entry && entry.object === object && typeof entry.text === "string" ? entry.text : null;
  }
  async writeSnapshotCache(object, text) {
    if (typeof object !== "string" || !/^qvault\/[a-f0-9-]{36}\/[a-f0-9-]{36}\.json$/.test(object) || typeof text !== "string") throw Error("Invalid snapshot copy");
    if (text.length > 2 * 1024 * 1024 + 65536) throw Error("Snapshot copy is too large");
    await this.put("snapshot-cache", { object, text });
  }
  // How long an unlocked vault may sit unused before it locks itself. Not a secret; kept beside the profile.
  // The saved password generator settings of this browser; null until they were saved once or if what is stored is not valid.
  async readGenerator() {
    const v = await this.value("generator");
    try {
      return v ? generatorOptions(v) : null;
    } catch {
      return null;
    }
  }
  async writeGenerator(v) {
    await this.put("generator", generatorOptions(v));
  }
  async readLockMinutes() {
    const v = await this.value("lock-minutes");
    return LOCK_MINUTES.includes(v) ? v : null;
  }
  async writeLockMinutes(v) {
    if (!LOCK_MINUTES.includes(v)) throw Error("Invalid lock time");
    await this.put("lock-minutes", v);
  }
  // Whether showing a saved password in the editor needs the passkey again. On unless the person turned it off.
  async readConfirmReveal() {
    return await this.value("confirm-reveal") !== false;
  }
  async writeConfirmReveal(v) {
    if (typeof v !== "boolean") throw Error("Invalid setting");
    await this.put("confirm-reveal", v);
  }
  // Clearing the clipboard 30 seconds after a copy: on unless turned off.
  async readClipboardClear() {
    return await this.value("clipboard-clear") !== false;
  }
  async writeClipboardClear(v) {
    if (typeof v !== "boolean") throw Error("Invalid setting");
    await this.put("clipboard-clear", v);
  }
  async readCapability() {
    const c = await this.value("sync-capability");
    return c && typeof c.profileId === "string" && typeof c.bucket === "string" && typeof c.region === "string" && ["shared", "single"].includes(c.mode) && Number.isFinite(c.checkedAt) ? c : null;
  }
  async writeCapability({ profileId, bucket, region, mode, checkedAt }) {
    if (typeof profileId !== "string" || typeof bucket !== "string" || typeof region !== "string" || !["shared", "single"].includes(mode) || !Number.isFinite(checkedAt)) throw Error("Invalid capability record");
    await this.put("sync-capability", { profileId, bucket, region, mode, checkedAt });
  }
  async reset(expectedRevision, kind = "profile") {
    if (typeof expectedRevision !== "string" || !/^[a-f0-9-]{36}$/.test(expectedRevision)) throw Error("Refresh Setup before resetting this device");
    const P = await this.prefix(), db = await this.db();
    try {
      await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, "readwrite"), store = tx.objectStore(STORE), r = store.get(P + (kind === "settings" ? "setup-storage" : KEY));
        let conflict = false;
        r.onsuccess = () => {
          if (r.result?.revision !== expectedRevision) {
            conflict = true;
            tx.abort();
            return;
          }
          const active = store.get(P + KEY);
          active.onsuccess = () => {
            if (kind === "settings" && active.result) {
              conflict = true;
              tx.abort();
              return;
            }
            for (const k of SLOT_KEYS) store.delete(P + k);
          };
        };
        tx.oncomplete = resolve;
        tx.onabort = () => reject(Error(conflict ? "Profile changed. Open Reset this device again and review it." : "Local reset aborted"));
        tx.onerror = () => reject(Error("Could not reset this device"));
      });
    } finally {
      db.close();
    }
  }
};
async function acquireProfileLease(locks = globalThis.navigator?.locks) {
  if (!locks?.request) throw Error("This browser does not support exclusive QVault sessions");
  let release;
  const done = new Promise((r) => {
    release = r;
  });
  let resolveReady, rejectReady;
  const ready = new Promise((r, j) => {
    resolveReady = r;
    rejectReady = j;
  });
  const request = locks.request("qvault-profile-session", { mode: "exclusive", ifAvailable: true }, async (lock) => {
    if (!lock) {
      rejectReady(Error("QVault is already unlocked in another tab"));
      return;
    }
    resolveReady(release);
    await done;
  });
  request.catch(rejectReady);
  return ready;
}

// src/participant-state.js
function validateParticipantState(state, keyId) {
  const bls = state?.kind === "bls", shareName = (bls ? "blskeyshare/" : "keyshare/") + keyId;
  if (!state || state.kind !== void 0 && !bls || state.version !== 1 || state.keyId !== keyId || typeof keyId !== "string" || !/^[A-Za-z0-9_:/.-]{1,256}$/.test(keyId) || !/^[a-f0-9]{32}$/.test(state.sidecarId) || !Array.isArray(state.entries) || state.entries.length !== 2) throw Error("Invalid saved participant");
  const map = /* @__PURE__ */ new Map();
  for (const pair of state.entries) {
    if (!Array.isArray(pair) || pair.length !== 2 || !["identity", shareName].includes(pair[0]) || map.has(pair[0])) throw Error("Invalid saved participant entries");
    map.set(pair[0], fromBase64(pair[1], 65536));
  }
  const identity = JSON.parse(new TextDecoder().decode(map.get("identity"))), share = JSON.parse(new TextDecoder().decode(map.get(shareName)));
  if (identity.sidecarId !== state.sidecarId) throw Error("Saved participant identity mismatch");
  for (const field2 of ["identityPrivateX448", "identityPublicX448", "signedPreKeyPrivateX448", "signedPreKeyPublicX448", "signingPrivateEd448", "signingPublicEd448", "preKeySignature"]) if (typeof identity[field2] !== "string" || !/^([a-f0-9]{2}){32,128}$/.test(identity[field2])) throw Error("Incomplete saved participant identity");
  if (bls) {
    let ok = false;
    try {
      ok = share.curve === "BLS12-381" && Number.isInteger(share.partyId) && share.partyId >= 1 && share.partyId <= 16 && fromBase64(share.skShareB64, 32).length === 32 && fromBase64(share.verificationKeyB64, 48).length === 48;
    } catch {
    }
    if (!ok) throw Error("Invalid saved BLS share");
    return map;
  }
  if (fromBase64(share.n, 512).length !== 256 || fromBase64(share.e, 8).length === 0 || fromBase64(share.dShare, 2048).length === 0) throw Error("Invalid saved RSA share");
  return map;
}
function blsPublicKey(state) {
  try {
    if (state?.kind !== "bls" || !Array.isArray(state.entries)) return null;
    const entry = state.entries.find((e) => e?.[0] === "blskeyshare/" + state.keyId);
    if (!entry) return null;
    const raw = fromBase64(entry[1], 65536), key = JSON.parse(new TextDecoder().decode(raw)).verificationKeyB64;
    return typeof key === "string" && fromBase64(key, 48).length === 48 ? key : null;
  } catch {
    return null;
  }
}
function validateProfilePayload(payload) {
  if (!payload || payload.version !== 1 || typeof payload.credentials?.accessKey !== "string" || !payload.credentials.accessKey || typeof payload.credentials?.secretKey !== "string" || !payload.credentials.secretKey || typeof payload.credentials.region !== "string" || !/^[-a-z0-9]{1,64}$/.test(payload.credentials.region) || typeof payload.credentials.bucket !== "string" || !/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(payload.credentials.bucket) || !Array.isArray(payload.participants)) throw Error("Invalid protected profile payload");
  if (payload.topology !== void 0 && !["hosted", "local"].includes(payload.topology) || payload.participants.length !== ({ hosted: 1, local: 0 }[payload.topology] ?? 2)) throw Error("Invalid protected profile payload");
  if (payload.topology === "local" && (payload.keyId !== "local" || payload.localKey === void 0)) throw Error("Invalid protected profile payload");
  for (const p of payload.participants) validateParticipantState(p, payload.keyId);
  if (new Set(payload.participants.map((p) => p.sidecarId)).size !== payload.participants.length) throw Error("Duplicate participant identity");
  if (payload.storageCredentials) validateStorageCredentials(payload.storageCredentials);
  if (payload.localKey !== void 0) {
    let raw;
    try {
      raw = fromBase64(payload.localKey, 32);
    } catch {
      throw Error("Invalid protected profile payload");
    }
    const size = raw.length;
    raw.fill(0);
    if (size !== 32) throw Error("Invalid protected profile payload");
  }
  return payload;
}

// src/snapshot-discovery.js
function field(xml, name) {
  const matches = [...xml.matchAll(new RegExp("<" + name + ">([\\s\\S]*?)</" + name + ">", "g"))];
  if (matches.length !== 1) throw Error("Invalid cloud snapshot listing");
  return matches[0][1].replace(/&(?:amp|lt|gt|quot|apos);/g, (e) => ({ "&amp;": "&", "&lt;": "<", "&gt;": ">", "&quot;": '"', "&apos;": "'" })[e]).replace(/&#(?:x([0-9a-f]+)|(\d+));/gi, (_, h, d) => String.fromCodePoint(parseInt(h || d, h ? 16 : 10)));
}
function parseSnapshotPage(xml, profileId) {
  if (xml.length > 4 * 1024 * 1024 || /<!DOCTYPE|<!ENTITY/i.test(xml) || !/<ListBucketResult(?:\s[^>]*)?>/.test(xml) || !/<\/ListBucketResult>\s*$/.test(xml)) throw Error("Invalid cloud snapshot listing");
  const prefix = "qvault/" + profileId + "/", items = [];
  for (const match of xml.matchAll(/<Contents>([\s\S]*?)<\/Contents>/g)) {
    const key = field(match[1], "Key");
    if (!key.startsWith(prefix)) throw Error("Cloud listing returned another vault");
    if (!/^[a-f0-9-]{36}\.json$/.test(key.slice(prefix.length))) continue;
    const modified = Date.parse(field(match[1], "LastModified"));
    if (!Number.isFinite(modified)) throw Error("Invalid cloud snapshot date");
    items.push({ object: key, modified });
  }
  const truncated = field(xml, "IsTruncated");
  if (!["true", "false"].includes(truncated)) throw Error("Invalid cloud snapshot listing");
  return { items, next: truncated === "true" ? field(xml, "NextContinuationToken") : null };
}
async function listSnapshots({ requestPage, profileId, signal }) {
  let token = null;
  const items = [], seen = /* @__PURE__ */ new Set(), tokens = /* @__PURE__ */ new Set();
  do {
    if (signal?.aborted) throw Error("Vault locked");
    const page = parseSnapshotPage(await requestPage(token), profileId);
    for (const item of page.items) {
      if (seen.has(item.object)) continue;
      seen.add(item.object);
      if (items.length >= 1e4) throw Error("Too many cloud snapshots. Recovery needs review.");
      items.push(item);
    }
    token = page.next;
    if (token) {
      if (tokens.has(token) || tokens.size >= 100) throw Error("Invalid cloud snapshot pagination");
      tokens.add(token);
    }
  } while (token);
  return items;
}
async function discoverSnapshot({ requestPage, profileId, reference, signal }) {
  const items = await listSnapshots({ requestPage, profileId, signal });
  let latest = null, tied = false;
  for (const item of items) {
    if (!latest || item.modified > latest.modified) {
      latest = item;
      tied = false;
    } else if (item.modified === latest.modified) tied = true;
  }
  if (tied) throw Error("Several cloud snapshots have the same date. Recovery needs review; no snapshot was selected.");
  if (reference && !items.some((item) => item.object === reference.object)) throw Error("Saved cloud snapshot is missing from the listing. Your profile was not changed.");
  return latest ? { object: latest.object } : null;
}

// src/sync-transport.js
var FORMAT = "qvault-sync-head-v1";
var SyncUnavailable = class extends Error {
  constructor(message) {
    super(message);
    this.name = "SyncUnavailable";
    this.code = "SYNC_UNAVAILABLE";
  }
};
var SyncConflict = class extends Error {
  constructor() {
    super("Cloud state changed. Retrying the merge.");
    this.name = "SyncConflict";
  }
};
var sleep = (ms, signal) => new Promise((resolve, reject) => {
  if (signal?.aborted) return reject(Error("Vault locked"));
  const abort = () => {
    clearTimeout(timer);
    reject(Error("Vault locked"));
  };
  const timer = setTimeout(() => {
    signal?.removeEventListener("abort", abort);
    resolve();
  }, ms);
  signal?.addEventListener("abort", abort, { once: true });
});
var SyncTransport = class {
  constructor({ credentials, profileId, keyId, handle, fetcher, now = () => Date.now(), leaseWaitMs = 6e4, leaseTtlMs = 3e5, operationMs = 12e4 }) {
    if (!/^[a-f0-9-]{36}$/.test(profileId)) throw Error("Invalid sync profile");
    Object.assign(this, { credentials, profileId, keyId, handle, now, leaseWaitMs, leaseTtlMs, operationMs });
    this.prefix = "qvault/" + profileId + "/sync/v1/";
    this.fetcher = fetcher || new AwsClient({ accessKeyId: credentials.accessKey, secretAccessKey: credentials.secretKey, service: "s3", region: credentials.region, retries: 0 });
  }
  page(signal) {
    return async (token) => {
      const url = new URL("https://qstorage.quilibrium.com/" + this.credentials.bucket);
      url.searchParams.set("list-type", "2");
      url.searchParams.set("prefix", "qvault/" + this.profileId + "/");
      url.searchParams.set("max-keys", "1000");
      if (token) url.searchParams.set("continuation-token", token);
      const r = await this.fetcher.fetch(url.toString(), { method: "GET", redirect: "error", cache: "no-store", signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(15e3)]) : AbortSignal.timeout(15e3) });
      if (!r.ok) throw Object.assign(Error(r.status === 403 ? "QVault cannot list cloud backups. Allow this account to list the vault\u2019s storage, then unlock again. No saved data was changed." : "Cloud backup discovery HTTP " + r.status), { status: r.status });
      return r.text();
    };
  }
  async latestSnapshot(reference, signal) {
    return discoverSnapshot({ profileId: this.profileId, reference, signal, requestPage: this.page(signal) });
  }
  async listSnapshotItems(signal) {
    return listSnapshots({ profileId: this.profileId, signal, requestPage: this.page(signal) });
  }
  // Only this profile's own immutable snapshots (<uuid>.json directly under its prefix) can be deleted.
  async deleteSnapshot(object, signal) {
    const base = "qvault/" + this.profileId + "/";
    if (typeof object !== "string" || !object.startsWith(base) || !/^[a-f0-9-]{36}\.json$/.test(object.slice(base.length))) throw Error("Invalid cloud snapshot name");
    return this.fetcher.fetch("https://qstorage.quilibrium.com/" + this.credentials.bucket + "/" + object, { method: "DELETE", redirect: "error", cache: "no-store", signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(15e3)]) : AbortSignal.timeout(15e3) });
  }
  // Housekeeping after a save. Keeps the newest snapshots and anything recent, never the ones in `protect`; quiet when not permitted.
  async pruneSnapshots({ keep = 20, minAgeMs = 30 * 864e5, maxDeletes = 50, protect = [], signal } = {}) {
    let items;
    try {
      items = await this.listSnapshotItems(signal);
    } catch {
      return { deleted: 0, denied: true };
    }
    const safe = new Set(protect.filter(Boolean)), cutoff = this.now() - minAgeMs;
    const victims = items.sort((a, b) => b.modified - a.modified || a.object.localeCompare(b.object)).slice(keep).filter((i) => i.modified < cutoff && !safe.has(i.object)).reverse().slice(0, maxDeletes);
    let deleted = 0;
    for (const item of victims) {
      let r;
      try {
        r = await this.deleteSnapshot(item.object, signal);
      } catch {
        return { deleted, denied: true };
      }
      if (r.ok || r.status === 404) deleted++;
      else return { deleted, denied: true };
    }
    return { deleted, denied: false };
  }
  async request(name, { method = "GET", body, etag, create = false, signal } = {}) {
    if (!/^[a-z0-9/._-]+$/.test(name)) throw Error("Invalid sync object");
    const headers = {};
    if (body !== void 0) headers["Content-Type"] = "application/json";
    if (etag) headers["If-Match"] = etag;
    if (create) headers["If-None-Match"] = "*";
    if (method === "GET") headers.Range = "bytes=0-";
    return this.fetcher.fetch("https://qstorage.quilibrium.com/" + this.credentials.bucket + "/" + this.prefix + name, { method, body: body === void 0 ? void 0 : JSON.stringify(body), headers, redirect: "error", cache: "no-store", signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(15e3)]) : AbortSignal.timeout(15e3) });
  }
  etag(response) {
    const value = response.headers.get("etag");
    if (!value || !/^"[^"\r\n]{1,200}"$/.test(value)) throw Error("QStorage must return a strong ETag for safe sync");
    return value;
  }
  async json(response, max = 131072) {
    const text = await response.text();
    if (text.length > max) throw Error("Oversized sync metadata");
    try {
      return JSON.parse(text);
    } catch {
      throw Error("Invalid sync metadata");
    }
  }
  async verify(signal) {
    if (this.verified) return;
    const name = "probes/" + crypto.randomUUID() + ".json";
    try {
      await this.probe(name, signal);
    } finally {
      try {
        await this.request(name, { method: "DELETE", signal });
      } catch {
      }
    }
  }
  async probe(name, signal) {
    let r = await this.request(name, { method: "PUT", body: { probe: 1 }, create: true, signal });
    if (!r.ok) throw Error("QStorage sync check HTTP " + r.status);
    let tag = this.etag(r);
    r = await this.request(name, { method: "PUT", body: { probe: 2 }, create: true, signal });
    if (r.status !== 412) {
      if (r.ok || [405, 501].includes(r.status)) throw new SyncUnavailable("QStorage does not enforce conditional create; automatic sync is unavailable");
      throw Error("QStorage conditional create check HTTP " + r.status);
    }
    r = await this.request(name, { method: "PUT", body: { probe: 3 }, etag: '"qvault-stale-etag"', signal });
    if (r.status !== 412) {
      if (r.ok || [405, 501].includes(r.status)) throw new SyncUnavailable("QStorage does not enforce conditional update; automatic sync is unavailable");
      throw Error("QStorage conditional update check HTTP " + r.status);
    }
    r = await this.request(name, { method: "PUT", body: { probe: 4 }, etag: tag, signal });
    if (!r.ok) throw Error("QStorage conditional update check failed");
    const current = this.etag(r);
    r = await this.request(name, { method: "PUT", body: { probe: 5 }, etag: tag, signal });
    if (r.status !== 412) {
      if (r.ok) throw new SyncUnavailable("QStorage accepts stale updates; automatic sync is unavailable");
      throw Error("QStorage stale update check HTTP " + r.status);
    }
    r = await this.request(name, { signal });
    if (!r.ok || this.etag(r) !== current || (await this.json(r)).probe !== 4) throw Error("QStorage sync readback check failed");
    this.verified = true;
  }
  aad() {
    return new TextEncoder().encode(JSON.stringify({ format: FORMAT, profileId: this.profileId, keyId: this.keyId }));
  }
  async encode(state) {
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const bytes = new TextEncoder().encode(JSON.stringify(state));
    try {
      return { format: FORMAT, profileId: this.profileId, keyId: this.keyId, nonce: toBase64(nonce), ciphertext: toBase64(new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: this.aad() }, this.handle.key, bytes))) };
    } finally {
      bytes.fill(0);
    }
  }
  async decode(record) {
    if (record.format !== FORMAT || record.profileId !== this.profileId || record.keyId !== this.keyId || fromBase64(record.nonce, 12).length !== 12) throw Error("Unexpected cloud sync head");
    let bytes;
    try {
      bytes = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromBase64(record.nonce), additionalData: this.aad() }, this.handle.key, fromBase64(record.ciphertext, 65536)));
      const s = JSON.parse(new TextDecoder().decode(bytes));
      if (s.version !== 1 || !/^[a-f0-9-]{36}$/.test(s.revision) || !Number.isSafeInteger(s.generation) || s.generation < 1 || !s.applied || typeof s.applied !== "object" || Array.isArray(s.applied) || Object.keys(s.applied).length > 128) throw Error();
      for (const [id, n] of Object.entries(s.applied)) if (!/^[a-f0-9-]{36}$/.test(id) || !Number.isSafeInteger(n) || n < 1) throw Error();
      if (s.reference && (!s.reference.object?.startsWith("qvault/" + this.profileId + "/") || !/^[-a-zA-Z0-9/._]+$/.test(s.reference.object))) throw Error();
      return s;
    } catch {
      throw Error("Cloud sync head authentication/format check failed");
    } finally {
      bytes?.fill(0);
    }
  }
  async readHead(signal) {
    const r = await this.request("head.json", { signal });
    if (r.status === 404) return null;
    if (!r.ok) throw Error("QStorage sync read HTTP " + r.status);
    return { etag: this.etag(r), state: await this.decode(await this.json(r)) };
  }
  async publish(expected, state, signal) {
    const body = await this.encode(state);
    let r;
    try {
      r = await this.request("head.json", { method: "PUT", body, etag: expected?.etag, create: !expected, signal });
    } catch (e) {
      if (signal?.aborted) throw e;
      const found = await this.readHead(signal);
      if (found?.state.revision === state.revision) return found;
      throw Error("Cloud save outcome is unknown. Pending changes are retained for retry.");
    }
    if (r.status === 412) throw new SyncConflict();
    if (!r.ok) throw Error("QStorage sync publish HTTP " + r.status);
    return { etag: this.etag(r), state };
  }
  async withMpcLease(fn, { signal, onLost = () => {
  } } = {}) {
    await this.verify(signal);
    const owner = crypto.randomUUID(), started = this.now();
    let owned = null;
    while (!owned) {
      if (signal?.aborted) throw Error("Vault locked");
      if (this.now() - started > this.leaseWaitMs) throw Error("Another device is using the QKMS key. Sync will retry.");
      const r = await this.request("mpc-lease.json", { signal });
      let previous = null, serverTime;
      if (r.status === 404) {
        serverTime = Date.parse(r.headers.get("date"));
      } else {
        if (!r.ok) throw Error("QStorage key lease HTTP " + r.status);
        previous = { etag: this.etag(r), body: await this.json(r, 4096) };
        serverTime = Date.parse(r.headers.get("date"));
        if (typeof previous.body.owner !== "string" || !Number.isFinite(previous.body.expiresAt)) throw Error("Invalid key-operation lease");
      }
      if (!Number.isFinite(serverTime)) throw Error("QStorage server time is required for safe key-operation leases");
      if (previous && previous.body.expiresAt > serverTime) {
        await sleep(400 + Math.random() * 400, signal);
        continue;
      }
      const body = { owner, expiresAt: serverTime + this.leaseTtlMs };
      const put = await this.request("mpc-lease.json", { method: "PUT", body, etag: previous?.etag, create: !previous, signal });
      if (put.status === 412) continue;
      if (!put.ok) throw Error("QStorage lease acquire HTTP " + put.status);
      owned = { etag: this.etag(put), body };
    }
    const guard = new AbortController();
    let lost = false;
    const timer = setTimeout(() => {
      lost = true;
      guard.abort();
      onLost();
    }, this.operationMs);
    try {
      return await fn(AbortSignal.any([guard.signal, ...signal ? [signal] : []]));
    } finally {
      clearTimeout(timer);
      if (!lost) try {
        const r = await this.request("mpc-lease.json");
        if (r.ok) {
          const current = await this.json(r, 4096);
          if (current.owner === owner) await this.request("mpc-lease.json", { method: "PUT", etag: this.etag(r), body: { owner, expiresAt: 0 } });
        }
      } catch {
      }
    }
  }
};

// src/cloud-vault.js
var FORMAT3 = "qvault-passwords-v1";
var FORMAT22 = "qvault-passwords-v2";
var MAX2 = 1024 * 1024;
var enc = new TextEncoder();
function location2(credentials, profileId, object) {
  if (!/^[a-f0-9-]{36}$/.test(profileId) || typeof object !== "string" || !object.startsWith("qvault/" + profileId + "/") || !/^[a-zA-Z0-9/._-]+$/.test(object) || object.split("/").some((s) => s === "" || s === "." || s === "..")) throw Error("Invalid cloud vault reference");
  return "https://qstorage.quilibrium.com/" + credentials.bucket + "/" + object;
}
function client(c) {
  return new AwsClient({ accessKeyId: c.accessKey, secretAccessKey: c.secretKey, service: "s3", region: c.region, retries: 0 });
}
function aad(profileId, keyId, object, format = FORMAT3) {
  return enc.encode(JSON.stringify({ format, profileId, keyId, object }));
}
var wrapAad = (profileId, keyId, object) => enc.encode(JSON.stringify({ format: FORMAT22, purpose: "key-wrap", profileId, keyId, object }));
async function importLocalKey(localKey, usage) {
  let raw;
  try {
    raw = fromBase64(localKey, 32);
  } catch {
    throw Error("Invalid local vault key");
  }
  try {
    if (raw.length !== 32) throw Error("Invalid local vault key");
    return await crypto.subtle.importKey("raw", raw, "AES-GCM", false, [usage]);
  } finally {
    raw.fill(0);
  }
}
function validateEntries(entries) {
  if (!Array.isArray(entries) || entries.length > 1e3) throw Error("Invalid password collection");
  const ids = /* @__PURE__ */ new Set();
  for (const e of entries) {
    if (!e || typeof e.id !== "string" || !/^[a-f0-9-]{36}$/.test(e.id) || ids.has(e.id)) throw Error("Invalid password entry");
    ids.add(e.id);
    for (const f of ["title", "url", "username", "password"]) if (typeof e[f] !== "string" || e[f].length > 4096) throw Error("Invalid password entry");
    if (e.url) {
      const u = new URL(e.url);
      if (u.protocol !== "https:") throw Error("Use an HTTPS website URL");
    }
    if (e.note !== void 0 && (typeof e.note !== "string" || e.note.length > 4096)) throw Error("Invalid password entry");
    if (e.totp !== void 0 && (typeof e.totp !== "string" || !e.totp || e.totp.length > 512)) throw Error("Invalid password entry");
    const sealedOk = (v) => typeof v === "string" && v.length >= 64 && v.length <= 24e3;
    if (e.sealed !== void 0 && (!sealedOk(e.sealed) || e.password !== "")) throw Error("Invalid password entry");
    if (e.previous !== void 0 && (!e.previous || typeof e.previous.password !== "string" || e.previous.password.length > 4096 || typeof e.previous.at !== "string" || e.previous.at.length > 40 || e.previous.sealed !== void 0 && (!sealedOk(e.previous.sealed) || e.previous.password !== ""))) throw Error("Invalid password entry");
  }
  return entries;
}
var cached = async (cache, object) => {
  try {
    const text = await cache?.get?.(object);
    return typeof text === "string" && text.length <= MAX2 * 2 ? text : null;
  } catch {
    return null;
  }
};
var remember = async (cache, object, text) => {
  try {
    await cache?.put?.(object, text);
  } catch {
  }
};
async function saveCloudVault({ credentials, profileId, keyId, entries, peer, signal, localKey, cache, check = () => {
} }) {
  validateEntries(entries);
  const object = "qvault/" + profileId + "/" + crypto.randomUUID() + ".json";
  const bytes = enc.encode(JSON.stringify({ version: 1, entries }));
  if (bytes.length > MAX2) throw Error("Password collection is too large");
  const keyBytes = crypto.getRandomValues(new Uint8Array(32)), nonce = crypto.getRandomValues(new Uint8Array(12));
  const format = localKey === void 0 ? FORMAT3 : FORMAT22;
  let inner = null;
  try {
    check();
    if (format === FORMAT22) {
      const local = await importLocalKey(localKey, "encrypt"), wrapNonce = crypto.getRandomValues(new Uint8Array(12));
      inner = new Uint8Array(60);
      inner.set(wrapNonce);
      inner.set(new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: wrapNonce, additionalData: wrapAad(profileId, keyId, object) }, local, keyBytes)), 12);
      check();
    }
    const wrapped = await peer.call("encrypt", { keyId, value: toBase64(inner || keyBytes) });
    check();
    if (typeof wrapped.CiphertextBlob !== "string") throw Error("QKMS returned no wrapped key");
    const key = await crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, ["encrypt"]);
    const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad(profileId, keyId, object, format) }, key, bytes));
    check();
    const body = JSON.stringify({ format, profileId, keyId, wrappedKey: wrapped.CiphertextBlob, nonce: toBase64(nonce), ciphertext: toBase64(cipher) });
    const response = await client(credentials).fetch(location2(credentials, profileId, object), { method: "PUT", body, headers: { "Content-Type": "application/json", "If-None-Match": "*" }, redirect: "error", signal: AbortSignal.any([signal, AbortSignal.timeout(6e4)]) });
    check();
    if (!response.ok) throw Error("QStorage save HTTP " + response.status);
    await remember(cache, object, body);
    return { object };
  } finally {
    keyBytes.fill(0);
    bytes.fill(0);
    inner?.fill(0);
  }
}
async function loadCloudVault({ credentials, profileId, keyId, reference, peer, signal, localKey, cache, check = () => {
} }) {
  if (!reference) return [];
  check();
  location2(credentials, profileId, reference.object);
  const download = async () => {
    const response = await client(credentials).fetch(location2(credentials, profileId, reference.object), { method: "GET", redirect: "error", signal: AbortSignal.any([signal, AbortSignal.timeout(6e4)]) });
    check();
    if (!response.ok) throw Error("QStorage read HTTP " + response.status);
    const text2 = await response.text();
    check();
    if (text2.length > MAX2 * 2) throw Error("Cloud vault is too large");
    return text2;
  };
  const local = await cached(cache, reference.object);
  check();
  if (local !== null) {
    try {
      return await openSnapshot(local, { profileId, keyId, reference, peer, localKey, check });
    } catch {
      check();
    }
  }
  const text = await download(), entries = await openSnapshot(text, { profileId, keyId, reference, peer, localKey, check });
  await remember(cache, reference.object, text);
  return entries;
}
async function openSnapshot(text, { profileId, keyId, reference, peer, localKey, check }) {
  const record = JSON.parse(text);
  const v2 = record.format === FORMAT22;
  if (localKey !== void 0 && record.format === FORMAT3) throw Error("This cloud snapshot is not protected by the local vault key. It was rejected.");
  if (v2 && localKey === void 0) throw Error("This cloud snapshot needs the local vault key from its profile.");
  if (!v2 && record.format !== FORMAT3 || record.profileId !== profileId || record.keyId !== keyId || typeof record.wrappedKey !== "string" || record.wrappedKey.length > 16384) throw Error("Unexpected cloud vault");
  const nonce = fromBase64(record.nonce, 12);
  if (nonce.length !== 12) throw Error("Invalid cloud vault nonce");
  const local = v2 ? await importLocalKey(localKey, "decrypt") : null;
  const unwrapped = await peer.call("decrypt", { keyId, value: record.wrappedKey });
  check();
  let keyBytes;
  if (v2) {
    const blob = fromBase64(unwrapped.Plaintext, 60);
    try {
      if (blob.length !== 60) throw Error();
      keyBytes = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: blob.subarray(0, 12), additionalData: wrapAad(profileId, keyId, reference.object) }, local, blob.subarray(12)));
    } catch {
      throw Error("The local vault key does not open this cloud snapshot.");
    } finally {
      blob.fill(0);
    }
  } else keyBytes = fromBase64(unwrapped.Plaintext, 32);
  if (keyBytes.length !== 32) throw Error("Invalid recovered vault key");
  let bytes;
  try {
    const key = await crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, ["decrypt"]);
    bytes = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: aad(profileId, keyId, reference.object, record.format) }, key, fromBase64(record.ciphertext, MAX2 + 16)));
    check();
    const payload = JSON.parse(new TextDecoder().decode(bytes));
    if (payload.version !== 1) throw Error("Unsupported password collection");
    return validateEntries(payload.entries);
  } finally {
    keyBytes.fill(0);
    bytes?.fill(0);
  }
}

// src/single-device-session.js
var SingleDeviceSession = class {
  constructor(options) {
    Object.assign(this, options);
    this.entries = null;
    this.conflicts = [];
    this.mode = "single-device";
  }
  args() {
    return { credentials: storageCredentialsFor(this.payload), profileId: this.handle.profileId, keyId: this.payload.keyId, localKey: this.payload.localKey, cache: this.cache, peer: this.peer, signal: this.signal, check: this.check };
  }
  async init() {
    if (this.payload.sync?.generation || this.payload.sync?.pending) throw Error("This profile has shared sync history or pending changes. Single-computer mode cannot replace that history.");
    return this.refresh();
  }
  // Load the newest cloud copy if it is not the one already open, and remember it in the saved profile.
  async refresh() {
    const reference = await this.transport.latestSnapshot(this.payload.vault, this.signal);
    this.check();
    if (this.entries && reference?.object === this.payload.vault?.object) return this.entries;
    const entries = reference ? await this.withMpc((peer, signal) => this.load({ ...this.args(), reference, peer, signal }), this.signal) : [];
    this.check();
    if (reference?.object !== this.payload.vault?.object) {
      const payload = { ...this.payload, vault: reference };
      const record = await sealProfile(payload, this.handle);
      this.check();
      await this.store.save(record, this.recordRevision);
      this.check();
      this.payload = payload;
      this.recordRevision = record.revision;
    }
    this.entries = entries;
    return this.entries;
  }
  async commit(entries) {
    validateEntries(entries);
    const latest = await this.transport.latestSnapshot(this.payload.vault, this.signal);
    this.check();
    if (latest?.object !== this.payload.vault?.object) throw Error("Another computer just saved changes. They load within a few seconds; then make your change again. This change was not uploaded.");
    const reference = await this.save({ ...this.args(), entries });
    this.check();
    const payload = { ...this.payload, vault: reference };
    const record = await sealProfile(payload, this.handle);
    this.check();
    await this.store.save(record, this.recordRevision);
    this.check();
    this.payload = payload;
    this.recordRevision = record.revision;
    this.entries = entries;
    return entries;
  }
  async sync() {
    return this.refresh();
  }
  // Best-effort cloud housekeeping after a save; never affects the save itself.
  async prune() {
    try {
      if (typeof this.transport?.pruneSnapshots !== "function") return null;
      return await this.transport.pruneSnapshots({ protect: [this.payload?.vault?.object], signal: this.signal });
    } catch {
      return null;
    }
  }
  close() {
    this.entries = null;
    this.payload = null;
    this.handle = null;
  }
};

// src/sync-merge.js
var fields = ["title", "url", "username", "password", "note", "totp", "sealed"];
var optional = /* @__PURE__ */ new Set(["note", "totp", "sealed"]);
var canonical = (e) => e ? JSON.stringify([e.id, ...fields.map((k) => e[k] ?? "")]) : "null";
function sameEntries(a, b) {
  return JSON.stringify([...a].sort((x, y) => x.id.localeCompare(y.id)).map(canonical)) === JSON.stringify([...b].sort((x, y) => x.id.localeCompare(y.id)).map(canonical));
}
async function entryVersion(e) {
  const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonical(e))));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}
async function copy(local, remote) {
  const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode("qvault-conflict-v1|" + canonical(local) + "|" + canonical(remote))));
  bytes[6] = bytes[6] & 15 | 80;
  bytes[8] = bytes[8] & 63 | 128;
  const h = Array.from(bytes.slice(0, 16), (b) => b.toString(16).padStart(2, "0")).join("");
  return { ...local, id: [h.slice(0, 8), h.slice(8, 12), h.slice(12, 16), h.slice(16, 20), h.slice(20)].join("-"), title: local.title.slice(0, 4e3) + " (conflict copy)" };
}
async function mergeEntries(base, local, remote) {
  for (const list of [base, local, remote]) validateEntries(list);
  const maps = [base, local, remote].map((a) => new Map(a.map((e) => [e.id, e]))), result = /* @__PURE__ */ new Map(), conflicts = [];
  for (const id of /* @__PURE__ */ new Set([...maps[0].keys(), ...maps[1].keys(), ...maps[2].keys()])) {
    const [b, l, r] = maps.map((m) => m.get(id) || null);
    const put = (e) => {
      if (e) result.set(e.id, { ...e });
    };
    if (canonical(l) === canonical(b)) {
      put(r);
      continue;
    }
    if (canonical(r) === canonical(b) || canonical(l) === canonical(r)) {
      put(l);
      continue;
    }
    if (!l) {
      put(r);
      conflicts.push({ entryId: id, type: "delete-versus-edit" });
      continue;
    }
    if (!r) {
      put(await copy(l, null));
      conflicts.push({ entryId: id, type: "edit-versus-delete" });
      continue;
    }
    if (b) {
      const merged = { ...r };
      let collision = false;
      for (const f of fields) {
        const lv = l[f] ?? "", bv = b[f] ?? "", rv = r[f] ?? "";
        if (lv === bv) continue;
        if (rv === bv || lv === rv) {
          if (lv === "" && optional.has(f)) delete merged[f];
          else merged[f] = lv;
        } else collision = true;
      }
      if (merged.sealed && merged.password) collision = true;
      if (!collision) {
        put(merged);
        continue;
      }
    }
    put(r);
    put(await copy(l, r));
    conflicts.push({ entryId: id, type: "conflicting-edit" });
  }
  const entries = [...result.values()].sort((a, b) => a.id.localeCompare(b.id));
  validateEntries(entries);
  return { entries, conflicts };
}

// src/sync-session.js
var SyncSession = class {
  constructor({ transport, cache, store, recordRevision, handle, payload, deviceId, peer, withMpc, check = () => {
  }, signal, onLost = () => {
  }, load = loadCloudVault, save = saveCloudVault }) {
    Object.assign(this, { transport, cache, store, recordRevision, handle, payload, deviceId, peer, withMpc, check, signal, onLost, load, save });
    this.entries = null;
    this.head = null;
    this.conflicts = [];
  }
  args() {
    return { credentials: storageCredentialsFor(this.payload), profileId: this.handle.profileId, keyId: this.payload.keyId, localKey: this.payload.localKey, cache: this.cache, peer: this.peer, signal: this.signal, check: this.check };
  }
  floor(head) {
    const old = this.payload.sync;
    if (old?.generation && head.state.generation < old.generation) throw Error("Cloud sync rollback detected");
    if (old?.generation === head.state.generation && old.revision !== head.state.revision) throw Error("Cloud sync history changed unexpectedly");
  }
  async readHead() {
    let head = await this.transport.readHead(this.signal);
    this.check();
    if (!head) {
      if (this.payload.sync?.generation) throw Error("Cloud sync head is missing; previous state was not reset");
      const state = { version: 1, revision: crypto.randomUUID(), generation: 1, reference: this.payload.vault ?? null, applied: {} };
      try {
        head = await this.transport.publish(null, state, this.signal);
      } catch (e) {
        if (!(e instanceof SyncConflict)) throw e;
        head = await this.transport.readHead(this.signal);
        if (!head) throw Error("Cloud sync initialization race; retry");
      }
    }
    this.floor(head);
    return head;
  }
  async readEntries(head) {
    if (this.entries && this.head?.state.reference?.object === head.state.reference?.object) return this.entries;
    if (!head.state.reference) return [];
    const load = (signal) => this.withMpc((peer, operationSignal) => this.load({ ...this.args(), reference: head.state.reference, peer, signal: operationSignal }), signal);
    const result = this.payload.topology === "local" ? await load(this.signal) : await this.transport.withMpcLease(load, { signal: this.signal, onLost: this.onLost });
    this.check();
    return result;
  }
  async persist(payload) {
    const record = await sealProfile(payload, this.handle);
    this.check();
    await this.store.save(record, this.recordRevision);
    this.check();
    this.recordRevision = record.revision;
    this.payload = payload;
  }
  async adopt(head, entries, clearPending = false) {
    const sync = { ...this.payload.sync, generation: head.state.generation, revision: head.state.revision };
    if (clearPending) delete sync.pending;
    await this.persist({ ...this.payload, vault: head.state.reference, sync });
    this.head = head;
    this.entries = entries;
    return entries;
  }
  async init() {
    await this.transport.verify(this.signal);
    this.check();
    if (this.payload.sync?.pending) return this.flush();
    return this.pull();
  }
  async pull() {
    const head = await this.readHead();
    if (this.head?.etag === head.etag) return this.entries;
    const entries = await this.readEntries(head);
    return this.adopt(head, entries);
  }
  async commit(entries, base = this.entries) {
    validateEntries(entries);
    validateEntries(base);
    if (this.payload.sync?.pending) await this.flush();
    const counter = Math.max(this.payload.sync?.counter || 0, this.head?.state.applied[this.deviceId] || 0) + 1;
    const pending = { device: this.deviceId, sequence: counter, base, entries };
    await this.persist({ ...this.payload, sync: { ...this.payload.sync, counter, pending } });
    return this.flush();
  }
  async flush() {
    const pending = this.payload.sync?.pending;
    if (!pending) return this.pull();
    if (!/^[a-f0-9-]{36}$/.test(pending.device) || !Number.isSafeInteger(pending.sequence) || pending.sequence < 1) throw Error("Invalid pending sync change");
    validateEntries(pending.base);
    validateEntries(pending.entries);
    for (let attempt = 0; attempt < 6; attempt++) {
      this.check();
      const head = await this.readHead();
      const remote = await this.readEntries(head);
      if ((head.state.applied[pending.device] || 0) >= pending.sequence) {
        await this.adopt(head, remote, true);
        return this.entries;
      }
      const merged = await mergeEntries(pending.base, pending.entries, remote);
      this.check();
      const reference = sameEntries(merged.entries, remote) ? head.state.reference : await this.save({ ...this.args(), entries: merged.entries });
      this.check();
      const applied = { ...head.state.applied, [pending.device]: pending.sequence };
      if (Object.keys(applied).length > 128) throw Error("Too many linked device identities for this sync format");
      const next = { version: 1, revision: crypto.randomUUID(), generation: head.state.generation + 1, reference, applied, parent: head.state.revision };
      try {
        const published = await this.transport.publish(head, next, this.signal);
        this.check();
        this.conflicts = merged.conflicts;
        await this.adopt(published, merged.entries, true);
        return this.entries;
      } catch (e) {
        if (!(e instanceof SyncConflict)) throw e;
      }
    }
    throw Error("Other devices are saving repeatedly. Pending changes remain protected and will retry.");
  }
  async sync() {
    return this.payload.sync?.pending ? this.flush() : this.pull();
  }
  // Best-effort cloud housekeeping after a save; never affects the save itself.
  async prune() {
    try {
      if (typeof this.transport?.pruneSnapshots !== "function") return null;
      return await this.transport.pruneSnapshots({ protect: [this.payload?.vault?.object, this.head?.state?.reference?.object], signal: this.signal });
    } catch {
      return null;
    }
  }
  close() {
    this.entries = null;
    this.handle = null;
    this.head = null;
    this.payload = null;
  }
};

// src/local-peer.js
var LocalKeyPeer = class {
  constructor() {
    this.closed = false;
  }
  async call(action, { value } = {}) {
    if (this.closed) throw Error("Vault locked");
    if (action !== "encrypt" && action !== "decrypt") throw Error("Unsupported local key operation");
    let raw;
    try {
      raw = fromBase64(value, 60);
    } catch {
      throw Error("Refusing to store an unwrapped key");
    }
    const size = raw.length;
    raw.fill(0);
    if (size !== 60) throw Error("Refusing to store an unwrapped key");
    return action === "encrypt" ? { CiphertextBlob: value } : { Plaintext: value };
  }
  stop() {
    this.closed = true;
  }
};

// src/bls-peer.js
var enc2 = new TextEncoder();
var LABEL = "qvault-bls-wrap-v1";
var VERSION = 1;
var SALT = 32;
var NONCE = 12;
var INNER = 60;
var BLOB = 1 + SALT + NONCE + INNER + 16;
var NO_OPEN2 = "The QKMS key layer does not open this cloud snapshot.";
var BlsKeyPeer = class {
  // cache:false asks for a signature on every use; setup uses it to prove that a fresh signature opens what was written.
  // publicKey: the key's public key from the saved key share (see blsPublicKey). Every signature is checked against it before
  // it is used: a wrong signature would otherwise become a wrapping key that can never be made again, and the copy saved under it would be lost.
  constructor(inner, keyId, { cache = true, publicKey } = {}) {
    let size = 0;
    try {
      size = typeof publicKey === "string" ? fromBase64(publicKey, 48).length : 0;
    } catch {
    }
    if (size !== 48) throw Error("The BLS key layer needs the key's public key.");
    this.inner = inner;
    this.keyId = keyId;
    this.cache = cache;
    this.publicKey = publicKey;
    this.keys = /* @__PURE__ */ new Map();
    this.closed = false;
  }
  async wrapKey(salt) {
    const id = toBase64(salt);
    if (this.cache && this.keys.has(id)) return this.keys.get(id);
    const head = enc2.encode(LABEL + "\n" + this.keyId + "\n"), message = new Uint8Array(head.length + SALT);
    message.set(head);
    message.set(salt, head.length);
    const answer = await this.inner.call("bls-sign", { keyId: this.keyId, value: toBase64(message) }, 12e4);
    if (this.closed) throw Error("Vault locked");
    let signature;
    try {
      signature = fromBase64(answer?.Signature, 512);
    } catch {
      throw Error("QKMS returned no usable signature.");
    }
    try {
      if (signature.length !== 96) throw Error("QKMS returned no usable signature.");
      const checked = await this.inner.call("bls-verify", { publicKey: this.publicKey, message: toBase64(message), signature: toBase64(signature) }, 6e4);
      if (this.closed) throw Error("Vault locked");
      if (checked?.valid !== true) throw Error("QKMS returned a signature that does not belong to this vault's key. Nothing was opened or saved with it.");
      const material = await crypto.subtle.importKey("raw", signature, "HKDF", false, ["deriveKey"]);
      const key = await crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info: enc2.encode(LABEL + "/" + this.keyId) }, material, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
      if (this.cache) {
        if (this.keys.size >= 8) this.keys.delete(this.keys.keys().next().value);
        this.keys.set(id, key);
      }
      return key;
    } finally {
      signature.fill(0);
    }
  }
  async call(action, args = {}, timeout) {
    if (this.closed) throw Error("Vault locked");
    if (action !== "encrypt" && action !== "decrypt") return this.inner.call(action, args, timeout);
    if (args.keyId !== this.keyId) throw Error("Only this vault's key is allowed");
    const aad3 = enc2.encode(LABEL + "|" + this.keyId);
    if (action === "encrypt") {
      let raw;
      try {
        raw = fromBase64(args.value, INNER);
      } catch {
        throw Error("Refusing to store an unwrapped key");
      }
      try {
        if (raw.length !== INNER) throw Error("Refusing to store an unwrapped key");
        const salt = crypto.getRandomValues(new Uint8Array(SALT)), nonce = crypto.getRandomValues(new Uint8Array(NONCE)), key2 = await this.wrapKey(salt);
        const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad3 }, key2, raw)), blob2 = new Uint8Array(BLOB);
        blob2[0] = VERSION;
        blob2.set(salt, 1);
        blob2.set(nonce, 1 + SALT);
        blob2.set(sealed, 1 + SALT + NONCE);
        return { CiphertextBlob: toBase64(blob2) };
      } finally {
        raw.fill(0);
      }
    }
    let blob;
    try {
      blob = fromBase64(args.value, BLOB);
    } catch {
      throw Error(NO_OPEN2);
    }
    if (blob.length !== BLOB) throw Error(NO_OPEN2);
    if (blob[0] !== VERSION) throw Error("Unsupported QKMS key layer version.");
    const key = await this.wrapKey(blob.subarray(1, 1 + SALT));
    let plain2;
    try {
      plain2 = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: blob.subarray(1 + SALT, 1 + SALT + NONCE), additionalData: aad3 }, key, blob.subarray(1 + SALT + NONCE)));
    } catch {
      throw Error(NO_OPEN2);
    }
    try {
      return { Plaintext: toBase64(plain2) };
    } finally {
      plain2.fill(0);
    }
  }
  stop() {
    this.closed = true;
    this.keys.clear();
    this.inner.stop();
  }
};

// src/totp.js
var ALPHABET2 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
var HASHES = { SHA1: "SHA-1", SHA256: "SHA-256", SHA512: "SHA-512" };
var INVALID = "This is not a valid one-time code setup key.";
function secretOf(text) {
  const s = String(text).replace(/[\s-]/g, "").replace(/=+$/, "").toUpperCase();
  if (s.length < 8 || s.length > 256 || [...s].some((c) => !ALPHABET2.includes(c))) throw Error(INVALID);
  return s;
}
function bytesOf(secret) {
  const out = new Uint8Array(Math.floor(secret.length * 5 / 8));
  let bits = 0, value = 0, i = 0;
  for (const c of secret) {
    value = value << 5 | ALPHABET2.indexOf(c);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out[i++] = value >>> bits & 255;
    }
  }
  return out;
}
function parseTotp(text) {
  if (typeof text !== "string" || !text.trim() || text.length > 512) throw Error(INVALID);
  text = text.trim();
  if (!/^otpauth:/i.test(text)) {
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) throw Error(INVALID);
    return { secret: secretOf(text), algorithm: "SHA1", digits: 6, period: 30 };
  }
  let u;
  try {
    u = new URL(text);
  } catch {
    throw Error(INVALID);
  }
  if (u.protocol !== "otpauth:" || u.hostname.toLowerCase() !== "totp") throw Error(INVALID);
  const q = u.searchParams, algorithm = (q.get("algorithm") || "SHA1").toUpperCase().replace("-", ""), digits = Number(q.get("digits") || 6), period = Number(q.get("period") || 30);
  if (!q.get("secret") || !HASHES[algorithm] || ![6, 7, 8].includes(digits) || !Number.isInteger(period) || period < 5 || period > 300) throw Error(INVALID);
  return { secret: secretOf(q.get("secret")), algorithm, digits, period };
}
var plain = (p) => p.algorithm === "SHA1" && p.digits === 6 && p.period === 30;
var query = (p) => "secret=" + p.secret + (plain(p) ? "" : "&algorithm=" + p.algorithm + "&digits=" + p.digits + "&period=" + p.period);
function normalizeTotp(text) {
  const p = parseTotp(text);
  return plain(p) ? p.secret : "otpauth://totp/?" + query(p);
}
function totpUri(saved, title = "", username = "") {
  const p = parseTotp(saved), label = [title, username].filter(Boolean).join(":");
  return "otpauth://totp/" + encodeURIComponent(label) + "?" + query(p);
}
async function totpCode(saved, now = Date.now()) {
  const p = parseTotp(saved), seconds = Math.floor(now / 1e3), counter = Math.floor(seconds / p.period), message = new Uint8Array(8);
  new DataView(message.buffer).setBigUint64(0, BigInt(counter));
  const raw = bytesOf(p.secret);
  let mac;
  try {
    const key = await crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: HASHES[p.algorithm] }, false, ["sign"]);
    mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, message));
  } finally {
    raw.fill(0);
  }
  const o = mac[mac.length - 1] & 15, number = ((mac[o] & 127) << 24 | mac[o + 1] << 16 | mac[o + 2] << 8 | mac[o + 3]) >>> 0;
  return { code: String(number % 10 ** p.digits).padStart(p.digits, "0"), period: p.period, remaining: p.period - seconds % p.period };
}

// src/password-health.js
var COMMON = /* @__PURE__ */ new Set(["password", "passwort", "jelszo", "123456", "1234567", "12345678", "123456789", "1234567890", "qwerty", "qwertz", "qwertyuiop", "asdfghjkl", "zxcvbnm", "1q2w3e4r", "1qaz2wsx", "abc123", "letmein", "welcome", "admin", "administrator", "login", "iloveyou", "monkey", "dragon", "sunshine", "princess", "football", "baseball", "master", "shadow", "superman", "batman", "trustno1", "starwars", "secret", "changeme", "default", "guest", "root", "test", "summer", "winter", "spring", "autumn", "hello", "freedom", "whatever", "computer", "internet", "michael", "jordan", "charlie", "passw0rd", "p@ssw0rd", "p@ssword", "pa55word"]);
var LEET = { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i" };
var core = (p) => {
  const trimmed = p.toLowerCase().replace(/^[^a-z@$]+/, "").replace(/[^a-z]+$/, "");
  return [trimmed, [...trimmed].map((c) => LEET[c] ?? c).join("")];
};
var repeats = (p) => {
  for (let n = 1; n <= 4 && n * 2 <= p.length; n++) {
    const unit = p.slice(0, n);
    if (unit.repeat(Math.ceil(p.length / n)).slice(0, p.length) === p) return true;
  }
  return false;
};
var run = (p) => {
  if (p.length < 3) return false;
  const step = p.charCodeAt(1) - p.charCodeAt(0);
  if (Math.abs(step) !== 1) return false;
  for (let i = 2; i < p.length; i++) if (p.charCodeAt(i) - p.charCodeAt(i - 1) !== step) return false;
  return true;
};
var pool = (p) => (/[a-z]/.test(p) ? 26 : 0) + (/[A-Z]/.test(p) ? 26 : 0) + (/[0-9]/.test(p) ? 10 : 0) + (/[^a-zA-Z0-9\s]/.test(p) && /[\x21-\x7e]/.test(p.replace(/[a-zA-Z0-9]/g, "")) ? 33 : 0) + (/\s/.test(p) ? 1 : 0) + (/[^\x00-\x7f]/.test(p) ? 100 : 0);
function weakPassword(p) {
  if (typeof p !== "string" || !p) return false;
  if (p.length < 10) return true;
  if (COMMON.has(p.toLowerCase()) || core(p).some((w) => COMMON.has(w))) return true;
  if (new Set(p).size < 5 || repeats(p) || run(p)) return true;
  return p.length * Math.log2(Math.max(2, pool(p))) < 50;
}
function passwordHealth(entries) {
  const uses = /* @__PURE__ */ new Map();
  for (const e of entries) if (e.password) uses.set(e.password, (uses.get(e.password) || 0) + 1);
  const out = /* @__PURE__ */ new Map();
  for (const e of entries) {
    if (!e.password) continue;
    const flags = { ...weakPassword(e.password) ? { weak: true } : {}, ...uses.get(e.password) > 1 ? { reused: true } : {} };
    if (flags.weak || flags.reused) out.set(e.id, flags);
  }
  return out;
}

// src/lookalike.js
var SECOND = /* @__PURE__ */ new Set(["co", "com", "org", "net", "gov", "ac", "edu", "or", "ne", "go", "gob", "nom"]);
function siteName(host) {
  const labels = String(host || "").toLowerCase().replace(/\.$/, "").split(".").filter(Boolean);
  if (labels.length <= 2) return labels.join(".");
  const n = labels.length, two = labels[n - 1].length === 2 && SECOND.has(labels[n - 2]);
  return labels.slice(two ? -3 : -2).join(".");
}
function decodeLabel(label) {
  if (!label.startsWith("xn--")) return label;
  const input = label.slice(4), out = [], at = input.lastIndexOf("-");
  for (let i2 = 0; i2 < Math.max(at, 0); i2++) out.push(input.charCodeAt(i2));
  let n = 128, i = 0, bias = 72;
  const adapt = (delta, points, first) => {
    delta = first ? Math.floor(delta / 700) : delta >> 1;
    delta += Math.floor(delta / points);
    let k = 0;
    while (delta > 455) {
      delta = Math.floor(delta / 35);
      k += 36;
    }
    return k + Math.floor(36 * delta / (delta + 38));
  };
  for (let p = at > 0 ? at + 1 : 0; p < input.length; ) {
    const old = i;
    for (let w = 1, k = 36; ; k += 36) {
      if (p >= input.length) return label;
      const c = input.charCodeAt(p++), digit = c - 48 < 10 ? c - 22 : c - 97 < 26 ? c - 97 : 36;
      if (digit >= 36) return label;
      i += digit * w;
      const t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
      if (digit < t) break;
      w *= 36 - t;
    }
    bias = adapt(i - old, out.length + 1, old === 0);
    n += Math.floor(i / (out.length + 1));
    i %= out.length + 1;
    out.splice(i++, 0, n);
  }
  try {
    return String.fromCodePoint(...out);
  } catch {
    return label;
  }
}
var SAME = { "0": "o", "1": "l", "i": "l", "|": "l", "3": "e", "5": "s", "\u0430": "a", "\u0435": "e", "\u043E": "o", "\u0440": "p", "\u0441": "c", "\u0445": "x", "\u0443": "y", "\u0456": "l", "\u0458": "j", "\u0455": "s", "\u04BB": "h", "\u0501": "d", "\u0261": "g", "\u0131": "l", "\u03B1": "a", "\u03BF": "o", "\u03C1": "p", "\u03BD": "v", "\u03C4": "t" };
var look = (text) => [...text.normalize("NFKD").replace(/[̀-ͯ]/g, "")].map((c) => SAME[c] ?? c).join("").replace(/rn/g, "m").replace(/vv/g, "w");
function oneOff(a, b) {
  if (a === b) return false;
  if (Math.abs(a.length - b.length) > 1) return false;
  let i = 0;
  while (i < a.length && i < b.length && a[i] === b[i]) i++;
  if (a.length === b.length) return a.slice(i + 1) === b.slice(i + 1) || a[i] === b[i + 1] && a[i + 1] === b[i] && a.slice(i + 2) === b.slice(i + 2);
  const [long, short] = a.length > b.length ? [a, b] : [b, a];
  return long.slice(i + 1) === short.slice(i);
}
var parts = (origin) => {
  try {
    const u = new URL(origin);
    if (u.protocol !== "https:") return null;
    const host = u.hostname.toLowerCase(), name = siteName(host), shown = name.split(".").map(decodeLabel), label = shown[0];
    return { host, name, label, seen: look(label), ending: shown.slice(1).join(".") };
  } catch {
    return null;
  }
};
function lookalikeOf(origin, savedUrls) {
  const page = parts(origin);
  if (!page || !Array.isArray(savedUrls)) return null;
  const saved = /* @__PURE__ */ new Map();
  for (const url of savedUrls) {
    const s = typeof url === "string" ? parts(url) : null;
    if (s && !saved.has(s.name)) saved.set(s.name, s);
  }
  if (saved.has(page.name)) return null;
  const labels = page.host.split(".");
  for (const s of saved.values()) {
    if (s.name.includes(".") && ("." + page.host + ".").includes("." + s.name + ".")) return s.name;
    if (s.label.length < 4) continue;
    if (page.seen === s.seen && (page.label !== s.label || page.ending !== s.ending)) return s.name;
    if (s.seen.length >= 5 && oneOff(page.seen, s.seen)) return s.name;
    if (labels.some((l) => l.includes("-") && look(decodeLabel(l)).split("-").includes(s.seen))) return s.name;
  }
  return null;
}

// node_modules/@noble/hashes/esm/crypto.js
var crypto2 = typeof globalThis === "object" && "crypto" in globalThis ? globalThis.crypto : void 0;

// node_modules/@noble/hashes/esm/utils.js
function isBytes(a) {
  return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array";
}
function anumber(n) {
  if (!Number.isSafeInteger(n) || n < 0)
    throw new Error("positive integer expected, got " + n);
}
function abytes(b, ...lengths) {
  if (!isBytes(b))
    throw new Error("Uint8Array expected");
  if (lengths.length > 0 && !lengths.includes(b.length))
    throw new Error("Uint8Array expected of length " + lengths + ", got length=" + b.length);
}
function aexists(instance, checkFinished = true) {
  if (instance.destroyed)
    throw new Error("Hash instance has been destroyed");
  if (checkFinished && instance.finished)
    throw new Error("Hash#digest() has already been called");
}
function aoutput(out, instance) {
  abytes(out);
  const min = instance.outputLen;
  if (out.length < min) {
    throw new Error("digestInto() expects output buffer of length at least " + min);
  }
}
function clean(...arrays) {
  for (let i = 0; i < arrays.length; i++) {
    arrays[i].fill(0);
  }
}
function createView(arr) {
  return new DataView(arr.buffer, arr.byteOffset, arr.byteLength);
}
var hasHexBuiltin = /* @__PURE__ */ (() => (
  // @ts-ignore
  typeof Uint8Array.from([]).toHex === "function" && typeof Uint8Array.fromHex === "function"
))();
var hexes = /* @__PURE__ */ Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));
function bytesToHex(bytes) {
  abytes(bytes);
  if (hasHexBuiltin)
    return bytes.toHex();
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += hexes[bytes[i]];
  }
  return hex;
}
var asciis = { _0: 48, _9: 57, A: 65, F: 70, a: 97, f: 102 };
function asciiToBase16(ch) {
  if (ch >= asciis._0 && ch <= asciis._9)
    return ch - asciis._0;
  if (ch >= asciis.A && ch <= asciis.F)
    return ch - (asciis.A - 10);
  if (ch >= asciis.a && ch <= asciis.f)
    return ch - (asciis.a - 10);
  return;
}
function hexToBytes(hex) {
  if (typeof hex !== "string")
    throw new Error("hex string expected, got " + typeof hex);
  if (hasHexBuiltin)
    return Uint8Array.fromHex(hex);
  const hl = hex.length;
  const al = hl / 2;
  if (hl % 2)
    throw new Error("hex string expected, got unpadded hex of length " + hl);
  const array = new Uint8Array(al);
  for (let ai = 0, hi = 0; ai < al; ai++, hi += 2) {
    const n1 = asciiToBase16(hex.charCodeAt(hi));
    const n2 = asciiToBase16(hex.charCodeAt(hi + 1));
    if (n1 === void 0 || n2 === void 0) {
      const char = hex[hi] + hex[hi + 1];
      throw new Error('hex string expected, got non-hex character "' + char + '" at index ' + hi);
    }
    array[ai] = n1 * 16 + n2;
  }
  return array;
}
function utf8ToBytes(str) {
  if (typeof str !== "string")
    throw new Error("string expected");
  return new Uint8Array(new TextEncoder().encode(str));
}
function toBytes(data) {
  if (typeof data === "string")
    data = utf8ToBytes(data);
  abytes(data);
  return data;
}
function concatBytes(...arrays) {
  let sum = 0;
  for (let i = 0; i < arrays.length; i++) {
    const a = arrays[i];
    abytes(a);
    sum += a.length;
  }
  const res = new Uint8Array(sum);
  for (let i = 0, pad = 0; i < arrays.length; i++) {
    const a = arrays[i];
    res.set(a, pad);
    pad += a.length;
  }
  return res;
}
var Hash = class {
};
function createHasher(hashCons) {
  const hashC = (msg) => hashCons().update(toBytes(msg)).digest();
  const tmp = hashCons();
  hashC.outputLen = tmp.outputLen;
  hashC.blockLen = tmp.blockLen;
  hashC.create = () => hashCons();
  return hashC;
}
function randomBytes(bytesLength = 32) {
  if (crypto2 && typeof crypto2.getRandomValues === "function") {
    return crypto2.getRandomValues(new Uint8Array(bytesLength));
  }
  if (crypto2 && typeof crypto2.randomBytes === "function") {
    return Uint8Array.from(crypto2.randomBytes(bytesLength));
  }
  throw new Error("crypto.getRandomValues must be defined");
}

// node_modules/@noble/hashes/esm/_md.js
function setBigUint64(view, byteOffset, value, isLE) {
  if (typeof view.setBigUint64 === "function")
    return view.setBigUint64(byteOffset, value, isLE);
  const _32n2 = BigInt(32);
  const _u32_max = BigInt(4294967295);
  const wh = Number(value >> _32n2 & _u32_max);
  const wl = Number(value & _u32_max);
  const h = isLE ? 4 : 0;
  const l = isLE ? 0 : 4;
  view.setUint32(byteOffset + h, wh, isLE);
  view.setUint32(byteOffset + l, wl, isLE);
}
var HashMD = class extends Hash {
  constructor(blockLen, outputLen, padOffset, isLE) {
    super();
    this.finished = false;
    this.length = 0;
    this.pos = 0;
    this.destroyed = false;
    this.blockLen = blockLen;
    this.outputLen = outputLen;
    this.padOffset = padOffset;
    this.isLE = isLE;
    this.buffer = new Uint8Array(blockLen);
    this.view = createView(this.buffer);
  }
  update(data) {
    aexists(this);
    data = toBytes(data);
    abytes(data);
    const { view, buffer, blockLen } = this;
    const len = data.length;
    for (let pos = 0; pos < len; ) {
      const take = Math.min(blockLen - this.pos, len - pos);
      if (take === blockLen) {
        const dataView = createView(data);
        for (; blockLen <= len - pos; pos += blockLen)
          this.process(dataView, pos);
        continue;
      }
      buffer.set(data.subarray(pos, pos + take), this.pos);
      this.pos += take;
      pos += take;
      if (this.pos === blockLen) {
        this.process(view, 0);
        this.pos = 0;
      }
    }
    this.length += data.length;
    this.roundClean();
    return this;
  }
  digestInto(out) {
    aexists(this);
    aoutput(out, this);
    this.finished = true;
    const { buffer, view, blockLen, isLE } = this;
    let { pos } = this;
    buffer[pos++] = 128;
    clean(this.buffer.subarray(pos));
    if (this.padOffset > blockLen - pos) {
      this.process(view, 0);
      pos = 0;
    }
    for (let i = pos; i < blockLen; i++)
      buffer[i] = 0;
    setBigUint64(view, blockLen - 8, BigInt(this.length * 8), isLE);
    this.process(view, 0);
    const oview = createView(out);
    const len = this.outputLen;
    if (len % 4)
      throw new Error("_sha2: outputLen should be aligned to 32bit");
    const outLen = len / 4;
    const state = this.get();
    if (outLen > state.length)
      throw new Error("_sha2: outputLen bigger than state");
    for (let i = 0; i < outLen; i++)
      oview.setUint32(4 * i, state[i], isLE);
  }
  digest() {
    const { buffer, outputLen } = this;
    this.digestInto(buffer);
    const res = buffer.slice(0, outputLen);
    this.destroy();
    return res;
  }
  _cloneInto(to) {
    to || (to = new this.constructor());
    to.set(...this.get());
    const { blockLen, buffer, length, finished, destroyed, pos } = this;
    to.destroyed = destroyed;
    to.finished = finished;
    to.length = length;
    to.pos = pos;
    if (length % blockLen)
      to.buffer.set(buffer);
    return to;
  }
  clone() {
    return this._cloneInto();
  }
};
var SHA512_IV = /* @__PURE__ */ Uint32Array.from([
  1779033703,
  4089235720,
  3144134277,
  2227873595,
  1013904242,
  4271175723,
  2773480762,
  1595750129,
  1359893119,
  2917565137,
  2600822924,
  725511199,
  528734635,
  4215389547,
  1541459225,
  327033209
]);

// node_modules/@noble/hashes/esm/_u64.js
var U32_MASK64 = /* @__PURE__ */ BigInt(2 ** 32 - 1);
var _32n = /* @__PURE__ */ BigInt(32);
function fromBig(n, le = false) {
  if (le)
    return { h: Number(n & U32_MASK64), l: Number(n >> _32n & U32_MASK64) };
  return { h: Number(n >> _32n & U32_MASK64) | 0, l: Number(n & U32_MASK64) | 0 };
}
function split(lst, le = false) {
  const len = lst.length;
  let Ah = new Uint32Array(len);
  let Al = new Uint32Array(len);
  for (let i = 0; i < len; i++) {
    const { h, l } = fromBig(lst[i], le);
    [Ah[i], Al[i]] = [h, l];
  }
  return [Ah, Al];
}
var shrSH = (h, _l, s) => h >>> s;
var shrSL = (h, l, s) => h << 32 - s | l >>> s;
var rotrSH = (h, l, s) => h >>> s | l << 32 - s;
var rotrSL = (h, l, s) => h << 32 - s | l >>> s;
var rotrBH = (h, l, s) => h << 64 - s | l >>> s - 32;
var rotrBL = (h, l, s) => h >>> s - 32 | l << 64 - s;
function add(Ah, Al, Bh, Bl) {
  const l = (Al >>> 0) + (Bl >>> 0);
  return { h: Ah + Bh + (l / 2 ** 32 | 0) | 0, l: l | 0 };
}
var add3L = (Al, Bl, Cl) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0);
var add3H = (low, Ah, Bh, Ch) => Ah + Bh + Ch + (low / 2 ** 32 | 0) | 0;
var add4L = (Al, Bl, Cl, Dl) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0) + (Dl >>> 0);
var add4H = (low, Ah, Bh, Ch, Dh) => Ah + Bh + Ch + Dh + (low / 2 ** 32 | 0) | 0;
var add5L = (Al, Bl, Cl, Dl, El) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0) + (Dl >>> 0) + (El >>> 0);
var add5H = (low, Ah, Bh, Ch, Dh, Eh) => Ah + Bh + Ch + Dh + Eh + (low / 2 ** 32 | 0) | 0;

// node_modules/@noble/hashes/esm/sha2.js
var K512 = /* @__PURE__ */ (() => split([
  "0x428a2f98d728ae22",
  "0x7137449123ef65cd",
  "0xb5c0fbcfec4d3b2f",
  "0xe9b5dba58189dbbc",
  "0x3956c25bf348b538",
  "0x59f111f1b605d019",
  "0x923f82a4af194f9b",
  "0xab1c5ed5da6d8118",
  "0xd807aa98a3030242",
  "0x12835b0145706fbe",
  "0x243185be4ee4b28c",
  "0x550c7dc3d5ffb4e2",
  "0x72be5d74f27b896f",
  "0x80deb1fe3b1696b1",
  "0x9bdc06a725c71235",
  "0xc19bf174cf692694",
  "0xe49b69c19ef14ad2",
  "0xefbe4786384f25e3",
  "0x0fc19dc68b8cd5b5",
  "0x240ca1cc77ac9c65",
  "0x2de92c6f592b0275",
  "0x4a7484aa6ea6e483",
  "0x5cb0a9dcbd41fbd4",
  "0x76f988da831153b5",
  "0x983e5152ee66dfab",
  "0xa831c66d2db43210",
  "0xb00327c898fb213f",
  "0xbf597fc7beef0ee4",
  "0xc6e00bf33da88fc2",
  "0xd5a79147930aa725",
  "0x06ca6351e003826f",
  "0x142929670a0e6e70",
  "0x27b70a8546d22ffc",
  "0x2e1b21385c26c926",
  "0x4d2c6dfc5ac42aed",
  "0x53380d139d95b3df",
  "0x650a73548baf63de",
  "0x766a0abb3c77b2a8",
  "0x81c2c92e47edaee6",
  "0x92722c851482353b",
  "0xa2bfe8a14cf10364",
  "0xa81a664bbc423001",
  "0xc24b8b70d0f89791",
  "0xc76c51a30654be30",
  "0xd192e819d6ef5218",
  "0xd69906245565a910",
  "0xf40e35855771202a",
  "0x106aa07032bbd1b8",
  "0x19a4c116b8d2d0c8",
  "0x1e376c085141ab53",
  "0x2748774cdf8eeb99",
  "0x34b0bcb5e19b48a8",
  "0x391c0cb3c5c95a63",
  "0x4ed8aa4ae3418acb",
  "0x5b9cca4f7763e373",
  "0x682e6ff3d6b2b8a3",
  "0x748f82ee5defb2fc",
  "0x78a5636f43172f60",
  "0x84c87814a1f0ab72",
  "0x8cc702081a6439ec",
  "0x90befffa23631e28",
  "0xa4506cebde82bde9",
  "0xbef9a3f7b2c67915",
  "0xc67178f2e372532b",
  "0xca273eceea26619c",
  "0xd186b8c721c0c207",
  "0xeada7dd6cde0eb1e",
  "0xf57d4f7fee6ed178",
  "0x06f067aa72176fba",
  "0x0a637dc5a2c898a6",
  "0x113f9804bef90dae",
  "0x1b710b35131c471b",
  "0x28db77f523047d84",
  "0x32caab7b40c72493",
  "0x3c9ebe0a15c9bebc",
  "0x431d67c49c100d4c",
  "0x4cc5d4becb3e42b6",
  "0x597f299cfc657e2a",
  "0x5fcb6fab3ad6faec",
  "0x6c44198c4a475817"
].map((n) => BigInt(n))))();
var SHA512_Kh = /* @__PURE__ */ (() => K512[0])();
var SHA512_Kl = /* @__PURE__ */ (() => K512[1])();
var SHA512_W_H = /* @__PURE__ */ new Uint32Array(80);
var SHA512_W_L = /* @__PURE__ */ new Uint32Array(80);
var SHA512 = class extends HashMD {
  constructor(outputLen = 64) {
    super(128, outputLen, 16, false);
    this.Ah = SHA512_IV[0] | 0;
    this.Al = SHA512_IV[1] | 0;
    this.Bh = SHA512_IV[2] | 0;
    this.Bl = SHA512_IV[3] | 0;
    this.Ch = SHA512_IV[4] | 0;
    this.Cl = SHA512_IV[5] | 0;
    this.Dh = SHA512_IV[6] | 0;
    this.Dl = SHA512_IV[7] | 0;
    this.Eh = SHA512_IV[8] | 0;
    this.El = SHA512_IV[9] | 0;
    this.Fh = SHA512_IV[10] | 0;
    this.Fl = SHA512_IV[11] | 0;
    this.Gh = SHA512_IV[12] | 0;
    this.Gl = SHA512_IV[13] | 0;
    this.Hh = SHA512_IV[14] | 0;
    this.Hl = SHA512_IV[15] | 0;
  }
  // prettier-ignore
  get() {
    const { Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl } = this;
    return [Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl];
  }
  // prettier-ignore
  set(Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl) {
    this.Ah = Ah | 0;
    this.Al = Al | 0;
    this.Bh = Bh | 0;
    this.Bl = Bl | 0;
    this.Ch = Ch | 0;
    this.Cl = Cl | 0;
    this.Dh = Dh | 0;
    this.Dl = Dl | 0;
    this.Eh = Eh | 0;
    this.El = El | 0;
    this.Fh = Fh | 0;
    this.Fl = Fl | 0;
    this.Gh = Gh | 0;
    this.Gl = Gl | 0;
    this.Hh = Hh | 0;
    this.Hl = Hl | 0;
  }
  process(view, offset) {
    for (let i = 0; i < 16; i++, offset += 4) {
      SHA512_W_H[i] = view.getUint32(offset);
      SHA512_W_L[i] = view.getUint32(offset += 4);
    }
    for (let i = 16; i < 80; i++) {
      const W15h = SHA512_W_H[i - 15] | 0;
      const W15l = SHA512_W_L[i - 15] | 0;
      const s0h = rotrSH(W15h, W15l, 1) ^ rotrSH(W15h, W15l, 8) ^ shrSH(W15h, W15l, 7);
      const s0l = rotrSL(W15h, W15l, 1) ^ rotrSL(W15h, W15l, 8) ^ shrSL(W15h, W15l, 7);
      const W2h = SHA512_W_H[i - 2] | 0;
      const W2l = SHA512_W_L[i - 2] | 0;
      const s1h = rotrSH(W2h, W2l, 19) ^ rotrBH(W2h, W2l, 61) ^ shrSH(W2h, W2l, 6);
      const s1l = rotrSL(W2h, W2l, 19) ^ rotrBL(W2h, W2l, 61) ^ shrSL(W2h, W2l, 6);
      const SUMl = add4L(s0l, s1l, SHA512_W_L[i - 7], SHA512_W_L[i - 16]);
      const SUMh = add4H(SUMl, s0h, s1h, SHA512_W_H[i - 7], SHA512_W_H[i - 16]);
      SHA512_W_H[i] = SUMh | 0;
      SHA512_W_L[i] = SUMl | 0;
    }
    let { Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl } = this;
    for (let i = 0; i < 80; i++) {
      const sigma1h = rotrSH(Eh, El, 14) ^ rotrSH(Eh, El, 18) ^ rotrBH(Eh, El, 41);
      const sigma1l = rotrSL(Eh, El, 14) ^ rotrSL(Eh, El, 18) ^ rotrBL(Eh, El, 41);
      const CHIh = Eh & Fh ^ ~Eh & Gh;
      const CHIl = El & Fl ^ ~El & Gl;
      const T1ll = add5L(Hl, sigma1l, CHIl, SHA512_Kl[i], SHA512_W_L[i]);
      const T1h = add5H(T1ll, Hh, sigma1h, CHIh, SHA512_Kh[i], SHA512_W_H[i]);
      const T1l = T1ll | 0;
      const sigma0h = rotrSH(Ah, Al, 28) ^ rotrBH(Ah, Al, 34) ^ rotrBH(Ah, Al, 39);
      const sigma0l = rotrSL(Ah, Al, 28) ^ rotrBL(Ah, Al, 34) ^ rotrBL(Ah, Al, 39);
      const MAJh = Ah & Bh ^ Ah & Ch ^ Bh & Ch;
      const MAJl = Al & Bl ^ Al & Cl ^ Bl & Cl;
      Hh = Gh | 0;
      Hl = Gl | 0;
      Gh = Fh | 0;
      Gl = Fl | 0;
      Fh = Eh | 0;
      Fl = El | 0;
      ({ h: Eh, l: El } = add(Dh | 0, Dl | 0, T1h | 0, T1l | 0));
      Dh = Ch | 0;
      Dl = Cl | 0;
      Ch = Bh | 0;
      Cl = Bl | 0;
      Bh = Ah | 0;
      Bl = Al | 0;
      const All = add3L(T1l, sigma0l, MAJl);
      Ah = add3H(All, T1h, sigma0h, MAJh);
      Al = All | 0;
    }
    ({ h: Ah, l: Al } = add(this.Ah | 0, this.Al | 0, Ah | 0, Al | 0));
    ({ h: Bh, l: Bl } = add(this.Bh | 0, this.Bl | 0, Bh | 0, Bl | 0));
    ({ h: Ch, l: Cl } = add(this.Ch | 0, this.Cl | 0, Ch | 0, Cl | 0));
    ({ h: Dh, l: Dl } = add(this.Dh | 0, this.Dl | 0, Dh | 0, Dl | 0));
    ({ h: Eh, l: El } = add(this.Eh | 0, this.El | 0, Eh | 0, El | 0));
    ({ h: Fh, l: Fl } = add(this.Fh | 0, this.Fl | 0, Fh | 0, Fl | 0));
    ({ h: Gh, l: Gl } = add(this.Gh | 0, this.Gl | 0, Gh | 0, Gl | 0));
    ({ h: Hh, l: Hl } = add(this.Hh | 0, this.Hl | 0, Hh | 0, Hl | 0));
    this.set(Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl);
  }
  roundClean() {
    clean(SHA512_W_H, SHA512_W_L);
  }
  destroy() {
    clean(this.buffer);
    this.set(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
  }
};
var sha512 = /* @__PURE__ */ createHasher(() => new SHA512());

// node_modules/@noble/curves/esm/utils.js
var _0n = /* @__PURE__ */ BigInt(0);
var _1n = /* @__PURE__ */ BigInt(1);
function _abool2(value, title = "") {
  if (typeof value !== "boolean") {
    const prefix = title && `"${title}"`;
    throw new Error(prefix + "expected boolean, got type=" + typeof value);
  }
  return value;
}
function _abytes2(value, length, title = "") {
  const bytes = isBytes(value);
  const len = value?.length;
  const needsLen = length !== void 0;
  if (!bytes || needsLen && len !== length) {
    const prefix = title && `"${title}" `;
    const ofLen = needsLen ? ` of length ${length}` : "";
    const got = bytes ? `length=${len}` : `type=${typeof value}`;
    throw new Error(prefix + "expected Uint8Array" + ofLen + ", got " + got);
  }
  return value;
}
function hexToNumber(hex) {
  if (typeof hex !== "string")
    throw new Error("hex string expected, got " + typeof hex);
  return hex === "" ? _0n : BigInt("0x" + hex);
}
function bytesToNumberBE(bytes) {
  return hexToNumber(bytesToHex(bytes));
}
function bytesToNumberLE(bytes) {
  abytes(bytes);
  return hexToNumber(bytesToHex(Uint8Array.from(bytes).reverse()));
}
function numberToBytesBE(n, len) {
  return hexToBytes(n.toString(16).padStart(len * 2, "0"));
}
function numberToBytesLE(n, len) {
  return numberToBytesBE(n, len).reverse();
}
function ensureBytes(title, hex, expectedLength) {
  let res;
  if (typeof hex === "string") {
    try {
      res = hexToBytes(hex);
    } catch (e) {
      throw new Error(title + " must be hex string or Uint8Array, cause: " + e);
    }
  } else if (isBytes(hex)) {
    res = Uint8Array.from(hex);
  } else {
    throw new Error(title + " must be hex string or Uint8Array");
  }
  const len = res.length;
  if (typeof expectedLength === "number" && len !== expectedLength)
    throw new Error(title + " of length " + expectedLength + " expected, got " + len);
  return res;
}
function equalBytes(a, b) {
  if (a.length !== b.length)
    return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++)
    diff |= a[i] ^ b[i];
  return diff === 0;
}
function copyBytes(bytes) {
  return Uint8Array.from(bytes);
}
var isPosBig = (n) => typeof n === "bigint" && _0n <= n;
function inRange(n, min, max) {
  return isPosBig(n) && isPosBig(min) && isPosBig(max) && min <= n && n < max;
}
function aInRange(title, n, min, max) {
  if (!inRange(n, min, max))
    throw new Error("expected valid " + title + ": " + min + " <= n < " + max + ", got " + n);
}
function bitLen(n) {
  let len;
  for (len = 0; n > _0n; n >>= _1n, len += 1)
    ;
  return len;
}
var bitMask = (n) => (_1n << BigInt(n)) - _1n;
function _validateObject(object, fields2, optFields = {}) {
  if (!object || typeof object !== "object")
    throw new Error("expected valid options object");
  function checkField(fieldName, expectedType, isOpt) {
    const val = object[fieldName];
    if (isOpt && val === void 0)
      return;
    const current = typeof val;
    if (current !== expectedType || val === null)
      throw new Error(`param "${fieldName}" is invalid: expected ${expectedType}, got ${current}`);
  }
  Object.entries(fields2).forEach(([k, v]) => checkField(k, v, false));
  Object.entries(optFields).forEach(([k, v]) => checkField(k, v, true));
}
var notImplemented = () => {
  throw new Error("not implemented");
};
function memoized(fn) {
  const map = /* @__PURE__ */ new WeakMap();
  return (arg, ...args) => {
    const val = map.get(arg);
    if (val !== void 0)
      return val;
    const computed = fn(arg, ...args);
    map.set(arg, computed);
    return computed;
  };
}

// node_modules/@noble/curves/esm/abstract/modular.js
var _0n2 = BigInt(0);
var _1n2 = BigInt(1);
var _2n = /* @__PURE__ */ BigInt(2);
var _3n = /* @__PURE__ */ BigInt(3);
var _4n = /* @__PURE__ */ BigInt(4);
var _5n = /* @__PURE__ */ BigInt(5);
var _7n = /* @__PURE__ */ BigInt(7);
var _8n = /* @__PURE__ */ BigInt(8);
var _9n = /* @__PURE__ */ BigInt(9);
var _16n = /* @__PURE__ */ BigInt(16);
function mod(a, b) {
  const result = a % b;
  return result >= _0n2 ? result : b + result;
}
function pow2(x, power, modulo) {
  let res = x;
  while (power-- > _0n2) {
    res *= res;
    res %= modulo;
  }
  return res;
}
function invert(number, modulo) {
  if (number === _0n2)
    throw new Error("invert: expected non-zero number");
  if (modulo <= _0n2)
    throw new Error("invert: expected positive modulus, got " + modulo);
  let a = mod(number, modulo);
  let b = modulo;
  let x = _0n2, y = _1n2, u = _1n2, v = _0n2;
  while (a !== _0n2) {
    const q = b / a;
    const r = b % a;
    const m = x - u * q;
    const n = y - v * q;
    b = a, a = r, x = u, y = v, u = m, v = n;
  }
  const gcd = b;
  if (gcd !== _1n2)
    throw new Error("invert: does not exist");
  return mod(x, modulo);
}
function assertIsSquare(Fp2, root, n) {
  if (!Fp2.eql(Fp2.sqr(root), n))
    throw new Error("Cannot find square root");
}
function sqrt3mod4(Fp2, n) {
  const p1div4 = (Fp2.ORDER + _1n2) / _4n;
  const root = Fp2.pow(n, p1div4);
  assertIsSquare(Fp2, root, n);
  return root;
}
function sqrt5mod8(Fp2, n) {
  const p5div8 = (Fp2.ORDER - _5n) / _8n;
  const n2 = Fp2.mul(n, _2n);
  const v = Fp2.pow(n2, p5div8);
  const nv = Fp2.mul(n, v);
  const i = Fp2.mul(Fp2.mul(nv, _2n), v);
  const root = Fp2.mul(nv, Fp2.sub(i, Fp2.ONE));
  assertIsSquare(Fp2, root, n);
  return root;
}
function sqrt9mod16(P) {
  const Fp_ = Field(P);
  const tn = tonelliShanks(P);
  const c1 = tn(Fp_, Fp_.neg(Fp_.ONE));
  const c2 = tn(Fp_, c1);
  const c3 = tn(Fp_, Fp_.neg(c1));
  const c4 = (P + _7n) / _16n;
  return (Fp2, n) => {
    let tv1 = Fp2.pow(n, c4);
    let tv2 = Fp2.mul(tv1, c1);
    const tv3 = Fp2.mul(tv1, c2);
    const tv4 = Fp2.mul(tv1, c3);
    const e1 = Fp2.eql(Fp2.sqr(tv2), n);
    const e2 = Fp2.eql(Fp2.sqr(tv3), n);
    tv1 = Fp2.cmov(tv1, tv2, e1);
    tv2 = Fp2.cmov(tv4, tv3, e2);
    const e3 = Fp2.eql(Fp2.sqr(tv2), n);
    const root = Fp2.cmov(tv1, tv2, e3);
    assertIsSquare(Fp2, root, n);
    return root;
  };
}
function tonelliShanks(P) {
  if (P < _3n)
    throw new Error("sqrt is not defined for small field");
  let Q = P - _1n2;
  let S = 0;
  while (Q % _2n === _0n2) {
    Q /= _2n;
    S++;
  }
  let Z = _2n;
  const _Fp = Field(P);
  while (FpLegendre(_Fp, Z) === 1) {
    if (Z++ > 1e3)
      throw new Error("Cannot find square root: probably non-prime P");
  }
  if (S === 1)
    return sqrt3mod4;
  let cc = _Fp.pow(Z, Q);
  const Q1div2 = (Q + _1n2) / _2n;
  return function tonelliSlow(Fp2, n) {
    if (Fp2.is0(n))
      return n;
    if (FpLegendre(Fp2, n) !== 1)
      throw new Error("Cannot find square root");
    let M = S;
    let c = Fp2.mul(Fp2.ONE, cc);
    let t = Fp2.pow(n, Q);
    let R = Fp2.pow(n, Q1div2);
    while (!Fp2.eql(t, Fp2.ONE)) {
      if (Fp2.is0(t))
        return Fp2.ZERO;
      let i = 1;
      let t_tmp = Fp2.sqr(t);
      while (!Fp2.eql(t_tmp, Fp2.ONE)) {
        i++;
        t_tmp = Fp2.sqr(t_tmp);
        if (i === M)
          throw new Error("Cannot find square root");
      }
      const exponent = _1n2 << BigInt(M - i - 1);
      const b = Fp2.pow(c, exponent);
      M = i;
      c = Fp2.sqr(b);
      t = Fp2.mul(t, c);
      R = Fp2.mul(R, b);
    }
    return R;
  };
}
function FpSqrt(P) {
  if (P % _4n === _3n)
    return sqrt3mod4;
  if (P % _8n === _5n)
    return sqrt5mod8;
  if (P % _16n === _9n)
    return sqrt9mod16(P);
  return tonelliShanks(P);
}
var isNegativeLE = (num, modulo) => (mod(num, modulo) & _1n2) === _1n2;
var FIELD_FIELDS = [
  "create",
  "isValid",
  "is0",
  "neg",
  "inv",
  "sqrt",
  "sqr",
  "eql",
  "add",
  "sub",
  "mul",
  "pow",
  "div",
  "addN",
  "subN",
  "mulN",
  "sqrN"
];
function validateField(field2) {
  const initial = {
    ORDER: "bigint",
    MASK: "bigint",
    BYTES: "number",
    BITS: "number"
  };
  const opts = FIELD_FIELDS.reduce((map, val) => {
    map[val] = "function";
    return map;
  }, initial);
  _validateObject(field2, opts);
  return field2;
}
function FpPow(Fp2, num, power) {
  if (power < _0n2)
    throw new Error("invalid exponent, negatives unsupported");
  if (power === _0n2)
    return Fp2.ONE;
  if (power === _1n2)
    return num;
  let p = Fp2.ONE;
  let d = num;
  while (power > _0n2) {
    if (power & _1n2)
      p = Fp2.mul(p, d);
    d = Fp2.sqr(d);
    power >>= _1n2;
  }
  return p;
}
function FpInvertBatch(Fp2, nums, passZero = false) {
  const inverted = new Array(nums.length).fill(passZero ? Fp2.ZERO : void 0);
  const multipliedAcc = nums.reduce((acc, num, i) => {
    if (Fp2.is0(num))
      return acc;
    inverted[i] = acc;
    return Fp2.mul(acc, num);
  }, Fp2.ONE);
  const invertedAcc = Fp2.inv(multipliedAcc);
  nums.reduceRight((acc, num, i) => {
    if (Fp2.is0(num))
      return acc;
    inverted[i] = Fp2.mul(acc, inverted[i]);
    return Fp2.mul(acc, num);
  }, invertedAcc);
  return inverted;
}
function FpLegendre(Fp2, n) {
  const p1mod2 = (Fp2.ORDER - _1n2) / _2n;
  const powered = Fp2.pow(n, p1mod2);
  const yes = Fp2.eql(powered, Fp2.ONE);
  const zero = Fp2.eql(powered, Fp2.ZERO);
  const no = Fp2.eql(powered, Fp2.neg(Fp2.ONE));
  if (!yes && !zero && !no)
    throw new Error("invalid Legendre symbol result");
  return yes ? 1 : zero ? 0 : -1;
}
function nLength(n, nBitLength) {
  if (nBitLength !== void 0)
    anumber(nBitLength);
  const _nBitLength = nBitLength !== void 0 ? nBitLength : n.toString(2).length;
  const nByteLength = Math.ceil(_nBitLength / 8);
  return { nBitLength: _nBitLength, nByteLength };
}
function Field(ORDER, bitLenOrOpts, isLE = false, opts = {}) {
  if (ORDER <= _0n2)
    throw new Error("invalid field: expected ORDER > 0, got " + ORDER);
  let _nbitLength = void 0;
  let _sqrt = void 0;
  let modFromBytes = false;
  let allowedLengths = void 0;
  if (typeof bitLenOrOpts === "object" && bitLenOrOpts != null) {
    if (opts.sqrt || isLE)
      throw new Error("cannot specify opts in two arguments");
    const _opts = bitLenOrOpts;
    if (_opts.BITS)
      _nbitLength = _opts.BITS;
    if (_opts.sqrt)
      _sqrt = _opts.sqrt;
    if (typeof _opts.isLE === "boolean")
      isLE = _opts.isLE;
    if (typeof _opts.modFromBytes === "boolean")
      modFromBytes = _opts.modFromBytes;
    allowedLengths = _opts.allowedLengths;
  } else {
    if (typeof bitLenOrOpts === "number")
      _nbitLength = bitLenOrOpts;
    if (opts.sqrt)
      _sqrt = opts.sqrt;
  }
  const { nBitLength: BITS, nByteLength: BYTES } = nLength(ORDER, _nbitLength);
  if (BYTES > 2048)
    throw new Error("invalid field: expected ORDER of <= 2048 bytes");
  let sqrtP;
  const f = Object.freeze({
    ORDER,
    isLE,
    BITS,
    BYTES,
    MASK: bitMask(BITS),
    ZERO: _0n2,
    ONE: _1n2,
    allowedLengths,
    create: (num) => mod(num, ORDER),
    isValid: (num) => {
      if (typeof num !== "bigint")
        throw new Error("invalid field element: expected bigint, got " + typeof num);
      return _0n2 <= num && num < ORDER;
    },
    is0: (num) => num === _0n2,
    // is valid and invertible
    isValidNot0: (num) => !f.is0(num) && f.isValid(num),
    isOdd: (num) => (num & _1n2) === _1n2,
    neg: (num) => mod(-num, ORDER),
    eql: (lhs, rhs) => lhs === rhs,
    sqr: (num) => mod(num * num, ORDER),
    add: (lhs, rhs) => mod(lhs + rhs, ORDER),
    sub: (lhs, rhs) => mod(lhs - rhs, ORDER),
    mul: (lhs, rhs) => mod(lhs * rhs, ORDER),
    pow: (num, power) => FpPow(f, num, power),
    div: (lhs, rhs) => mod(lhs * invert(rhs, ORDER), ORDER),
    // Same as above, but doesn't normalize
    sqrN: (num) => num * num,
    addN: (lhs, rhs) => lhs + rhs,
    subN: (lhs, rhs) => lhs - rhs,
    mulN: (lhs, rhs) => lhs * rhs,
    inv: (num) => invert(num, ORDER),
    sqrt: _sqrt || ((n) => {
      if (!sqrtP)
        sqrtP = FpSqrt(ORDER);
      return sqrtP(f, n);
    }),
    toBytes: (num) => isLE ? numberToBytesLE(num, BYTES) : numberToBytesBE(num, BYTES),
    fromBytes: (bytes, skipValidation = true) => {
      if (allowedLengths) {
        if (!allowedLengths.includes(bytes.length) || bytes.length > BYTES) {
          throw new Error("Field.fromBytes: expected " + allowedLengths + " bytes, got " + bytes.length);
        }
        const padded = new Uint8Array(BYTES);
        padded.set(bytes, isLE ? 0 : padded.length - bytes.length);
        bytes = padded;
      }
      if (bytes.length !== BYTES)
        throw new Error("Field.fromBytes: expected " + BYTES + " bytes, got " + bytes.length);
      let scalar = isLE ? bytesToNumberLE(bytes) : bytesToNumberBE(bytes);
      if (modFromBytes)
        scalar = mod(scalar, ORDER);
      if (!skipValidation) {
        if (!f.isValid(scalar))
          throw new Error("invalid field element: outside of range 0..ORDER");
      }
      return scalar;
    },
    // TODO: we don't need it here, move out to separate fn
    invertBatch: (lst) => FpInvertBatch(f, lst),
    // We can't move this out because Fp6, Fp12 implement it
    // and it's unclear what to return in there.
    cmov: (a, b, c) => c ? b : a
  });
  return Object.freeze(f);
}

// node_modules/@noble/curves/esm/abstract/curve.js
var _0n3 = BigInt(0);
var _1n3 = BigInt(1);
function negateCt(condition, item) {
  const neg = item.negate();
  return condition ? neg : item;
}
function normalizeZ(c, points) {
  const invertedZs = FpInvertBatch(c.Fp, points.map((p) => p.Z));
  return points.map((p, i) => c.fromAffine(p.toAffine(invertedZs[i])));
}
function validateW(W, bits) {
  if (!Number.isSafeInteger(W) || W <= 0 || W > bits)
    throw new Error("invalid window size, expected [1.." + bits + "], got W=" + W);
}
function calcWOpts(W, scalarBits) {
  validateW(W, scalarBits);
  const windows = Math.ceil(scalarBits / W) + 1;
  const windowSize = 2 ** (W - 1);
  const maxNumber = 2 ** W;
  const mask = bitMask(W);
  const shiftBy = BigInt(W);
  return { windows, windowSize, mask, maxNumber, shiftBy };
}
function calcOffsets(n, window2, wOpts) {
  const { windowSize, mask, maxNumber, shiftBy } = wOpts;
  let wbits = Number(n & mask);
  let nextN = n >> shiftBy;
  if (wbits > windowSize) {
    wbits -= maxNumber;
    nextN += _1n3;
  }
  const offsetStart = window2 * windowSize;
  const offset = offsetStart + Math.abs(wbits) - 1;
  const isZero = wbits === 0;
  const isNeg = wbits < 0;
  const isNegF = window2 % 2 !== 0;
  const offsetF = offsetStart;
  return { nextN, offset, isZero, isNeg, isNegF, offsetF };
}
function validateMSMPoints(points, c) {
  if (!Array.isArray(points))
    throw new Error("array expected");
  points.forEach((p, i) => {
    if (!(p instanceof c))
      throw new Error("invalid point at index " + i);
  });
}
function validateMSMScalars(scalars, field2) {
  if (!Array.isArray(scalars))
    throw new Error("array of scalars expected");
  scalars.forEach((s, i) => {
    if (!field2.isValid(s))
      throw new Error("invalid scalar at index " + i);
  });
}
var pointPrecomputes = /* @__PURE__ */ new WeakMap();
var pointWindowSizes = /* @__PURE__ */ new WeakMap();
function getW(P) {
  return pointWindowSizes.get(P) || 1;
}
function assert0(n) {
  if (n !== _0n3)
    throw new Error("invalid wNAF");
}
var wNAF = class {
  // Parametrized with a given Point class (not individual point)
  constructor(Point, bits) {
    this.BASE = Point.BASE;
    this.ZERO = Point.ZERO;
    this.Fn = Point.Fn;
    this.bits = bits;
  }
  // non-const time multiplication ladder
  _unsafeLadder(elm, n, p = this.ZERO) {
    let d = elm;
    while (n > _0n3) {
      if (n & _1n3)
        p = p.add(d);
      d = d.double();
      n >>= _1n3;
    }
    return p;
  }
  /**
   * Creates a wNAF precomputation window. Used for caching.
   * Default window size is set by `utils.precompute()` and is equal to 8.
   * Number of precomputed points depends on the curve size:
   * 2^(𝑊−1) * (Math.ceil(𝑛 / 𝑊) + 1), where:
   * - 𝑊 is the window size
   * - 𝑛 is the bitlength of the curve order.
   * For a 256-bit curve and window size 8, the number of precomputed points is 128 * 33 = 4224.
   * @param point Point instance
   * @param W window size
   * @returns precomputed point tables flattened to a single array
   */
  precomputeWindow(point, W) {
    const { windows, windowSize } = calcWOpts(W, this.bits);
    const points = [];
    let p = point;
    let base = p;
    for (let window2 = 0; window2 < windows; window2++) {
      base = p;
      points.push(base);
      for (let i = 1; i < windowSize; i++) {
        base = base.add(p);
        points.push(base);
      }
      p = base.double();
    }
    return points;
  }
  /**
   * Implements ec multiplication using precomputed tables and w-ary non-adjacent form.
   * More compact implementation:
   * https://github.com/paulmillr/noble-secp256k1/blob/47cb1669b6e506ad66b35fe7d76132ae97465da2/index.ts#L502-L541
   * @returns real and fake (for const-time) points
   */
  wNAF(W, precomputes, n) {
    if (!this.Fn.isValid(n))
      throw new Error("invalid scalar");
    let p = this.ZERO;
    let f = this.BASE;
    const wo = calcWOpts(W, this.bits);
    for (let window2 = 0; window2 < wo.windows; window2++) {
      const { nextN, offset, isZero, isNeg, isNegF, offsetF } = calcOffsets(n, window2, wo);
      n = nextN;
      if (isZero) {
        f = f.add(negateCt(isNegF, precomputes[offsetF]));
      } else {
        p = p.add(negateCt(isNeg, precomputes[offset]));
      }
    }
    assert0(n);
    return { p, f };
  }
  /**
   * Implements ec unsafe (non const-time) multiplication using precomputed tables and w-ary non-adjacent form.
   * @param acc accumulator point to add result of multiplication
   * @returns point
   */
  wNAFUnsafe(W, precomputes, n, acc = this.ZERO) {
    const wo = calcWOpts(W, this.bits);
    for (let window2 = 0; window2 < wo.windows; window2++) {
      if (n === _0n3)
        break;
      const { nextN, offset, isZero, isNeg } = calcOffsets(n, window2, wo);
      n = nextN;
      if (isZero) {
        continue;
      } else {
        const item = precomputes[offset];
        acc = acc.add(isNeg ? item.negate() : item);
      }
    }
    assert0(n);
    return acc;
  }
  getPrecomputes(W, point, transform) {
    let comp = pointPrecomputes.get(point);
    if (!comp) {
      comp = this.precomputeWindow(point, W);
      if (W !== 1) {
        if (typeof transform === "function")
          comp = transform(comp);
        pointPrecomputes.set(point, comp);
      }
    }
    return comp;
  }
  cached(point, scalar, transform) {
    const W = getW(point);
    return this.wNAF(W, this.getPrecomputes(W, point, transform), scalar);
  }
  unsafe(point, scalar, transform, prev) {
    const W = getW(point);
    if (W === 1)
      return this._unsafeLadder(point, scalar, prev);
    return this.wNAFUnsafe(W, this.getPrecomputes(W, point, transform), scalar, prev);
  }
  // We calculate precomputes for elliptic curve point multiplication
  // using windowed method. This specifies window size and
  // stores precomputed values. Usually only base point would be precomputed.
  createCache(P, W) {
    validateW(W, this.bits);
    pointWindowSizes.set(P, W);
    pointPrecomputes.delete(P);
  }
  hasCache(elm) {
    return getW(elm) !== 1;
  }
};
function pippenger(c, fieldN, points, scalars) {
  validateMSMPoints(points, c);
  validateMSMScalars(scalars, fieldN);
  const plength = points.length;
  const slength = scalars.length;
  if (plength !== slength)
    throw new Error("arrays of points and scalars must have equal length");
  const zero = c.ZERO;
  const wbits = bitLen(BigInt(plength));
  let windowSize = 1;
  if (wbits > 12)
    windowSize = wbits - 3;
  else if (wbits > 4)
    windowSize = wbits - 2;
  else if (wbits > 0)
    windowSize = 2;
  const MASK = bitMask(windowSize);
  const buckets = new Array(Number(MASK) + 1).fill(zero);
  const lastBits = Math.floor((fieldN.BITS - 1) / windowSize) * windowSize;
  let sum = zero;
  for (let i = lastBits; i >= 0; i -= windowSize) {
    buckets.fill(zero);
    for (let j = 0; j < slength; j++) {
      const scalar = scalars[j];
      const wbits2 = Number(scalar >> BigInt(i) & MASK);
      buckets[wbits2] = buckets[wbits2].add(points[j]);
    }
    let resI = zero;
    for (let j = buckets.length - 1, sumI = zero; j > 0; j--) {
      sumI = sumI.add(buckets[j]);
      resI = resI.add(sumI);
    }
    sum = sum.add(resI);
    if (i !== 0)
      for (let j = 0; j < windowSize; j++)
        sum = sum.double();
  }
  return sum;
}
function createField(order, field2, isLE) {
  if (field2) {
    if (field2.ORDER !== order)
      throw new Error("Field.ORDER must match order: Fp == p, Fn == n");
    validateField(field2);
    return field2;
  } else {
    return Field(order, { isLE });
  }
}
function _createCurveFields(type, CURVE, curveOpts = {}, FpFnLE) {
  if (FpFnLE === void 0)
    FpFnLE = type === "edwards";
  if (!CURVE || typeof CURVE !== "object")
    throw new Error(`expected valid ${type} CURVE object`);
  for (const p of ["p", "n", "h"]) {
    const val = CURVE[p];
    if (!(typeof val === "bigint" && val > _0n3))
      throw new Error(`CURVE.${p} must be positive bigint`);
  }
  const Fp2 = createField(CURVE.p, curveOpts.Fp, FpFnLE);
  const Fn2 = createField(CURVE.n, curveOpts.Fn, FpFnLE);
  const _b = type === "weierstrass" ? "b" : "d";
  const params = ["Gx", "Gy", "a", _b];
  for (const p of params) {
    if (!Fp2.isValid(CURVE[p]))
      throw new Error(`CURVE.${p} must be valid field element of CURVE.Fp`);
  }
  CURVE = Object.freeze(Object.assign({}, CURVE));
  return { CURVE, Fp: Fp2, Fn: Fn2 };
}

// node_modules/@noble/curves/esm/abstract/edwards.js
var _0n4 = BigInt(0);
var _1n4 = BigInt(1);
var _2n2 = BigInt(2);
var _8n2 = BigInt(8);
function isEdValidXY(Fp2, CURVE, x, y) {
  const x2 = Fp2.sqr(x);
  const y2 = Fp2.sqr(y);
  const left = Fp2.add(Fp2.mul(CURVE.a, x2), y2);
  const right = Fp2.add(Fp2.ONE, Fp2.mul(CURVE.d, Fp2.mul(x2, y2)));
  return Fp2.eql(left, right);
}
function edwards(params, extraOpts = {}) {
  const validated = _createCurveFields("edwards", params, extraOpts, extraOpts.FpFnLE);
  const { Fp: Fp2, Fn: Fn2 } = validated;
  let CURVE = validated.CURVE;
  const { h: cofactor } = CURVE;
  _validateObject(extraOpts, {}, { uvRatio: "function" });
  const MASK = _2n2 << BigInt(Fn2.BYTES * 8) - _1n4;
  const modP = (n) => Fp2.create(n);
  const uvRatio2 = extraOpts.uvRatio || ((u, v) => {
    try {
      return { isValid: true, value: Fp2.sqrt(Fp2.div(u, v)) };
    } catch (e) {
      return { isValid: false, value: _0n4 };
    }
  });
  if (!isEdValidXY(Fp2, CURVE, CURVE.Gx, CURVE.Gy))
    throw new Error("bad curve params: generator point");
  function acoord(title, n, banZero = false) {
    const min = banZero ? _1n4 : _0n4;
    aInRange("coordinate " + title, n, min, MASK);
    return n;
  }
  function aextpoint(other) {
    if (!(other instanceof Point))
      throw new Error("ExtendedPoint expected");
  }
  const toAffineMemo = memoized((p, iz) => {
    const { X, Y, Z } = p;
    const is0 = p.is0();
    if (iz == null)
      iz = is0 ? _8n2 : Fp2.inv(Z);
    const x = modP(X * iz);
    const y = modP(Y * iz);
    const zz = Fp2.mul(Z, iz);
    if (is0)
      return { x: _0n4, y: _1n4 };
    if (zz !== _1n4)
      throw new Error("invZ was invalid");
    return { x, y };
  });
  const assertValidMemo = memoized((p) => {
    const { a, d } = CURVE;
    if (p.is0())
      throw new Error("bad point: ZERO");
    const { X, Y, Z, T } = p;
    const X2 = modP(X * X);
    const Y2 = modP(Y * Y);
    const Z2 = modP(Z * Z);
    const Z4 = modP(Z2 * Z2);
    const aX2 = modP(X2 * a);
    const left = modP(Z2 * modP(aX2 + Y2));
    const right = modP(Z4 + modP(d * modP(X2 * Y2)));
    if (left !== right)
      throw new Error("bad point: equation left != right (1)");
    const XY = modP(X * Y);
    const ZT = modP(Z * T);
    if (XY !== ZT)
      throw new Error("bad point: equation left != right (2)");
    return true;
  });
  class Point {
    constructor(X, Y, Z, T) {
      this.X = acoord("x", X);
      this.Y = acoord("y", Y);
      this.Z = acoord("z", Z, true);
      this.T = acoord("t", T);
      Object.freeze(this);
    }
    static CURVE() {
      return CURVE;
    }
    static fromAffine(p) {
      if (p instanceof Point)
        throw new Error("extended point not allowed");
      const { x, y } = p || {};
      acoord("x", x);
      acoord("y", y);
      return new Point(x, y, _1n4, modP(x * y));
    }
    // Uses algo from RFC8032 5.1.3.
    static fromBytes(bytes, zip215 = false) {
      const len = Fp2.BYTES;
      const { a, d } = CURVE;
      bytes = copyBytes(_abytes2(bytes, len, "point"));
      _abool2(zip215, "zip215");
      const normed = copyBytes(bytes);
      const lastByte = bytes[len - 1];
      normed[len - 1] = lastByte & ~128;
      const y = bytesToNumberLE(normed);
      const max = zip215 ? MASK : Fp2.ORDER;
      aInRange("point.y", y, _0n4, max);
      const y2 = modP(y * y);
      const u = modP(y2 - _1n4);
      const v = modP(d * y2 - a);
      let { isValid, value: x } = uvRatio2(u, v);
      if (!isValid)
        throw new Error("bad point: invalid y coordinate");
      const isXOdd = (x & _1n4) === _1n4;
      const isLastByteOdd = (lastByte & 128) !== 0;
      if (!zip215 && x === _0n4 && isLastByteOdd)
        throw new Error("bad point: x=0 and x_0=1");
      if (isLastByteOdd !== isXOdd)
        x = modP(-x);
      return Point.fromAffine({ x, y });
    }
    static fromHex(bytes, zip215 = false) {
      return Point.fromBytes(ensureBytes("point", bytes), zip215);
    }
    get x() {
      return this.toAffine().x;
    }
    get y() {
      return this.toAffine().y;
    }
    precompute(windowSize = 8, isLazy = true) {
      wnaf.createCache(this, windowSize);
      if (!isLazy)
        this.multiply(_2n2);
      return this;
    }
    // Useful in fromAffine() - not for fromBytes(), which always created valid points.
    assertValidity() {
      assertValidMemo(this);
    }
    // Compare one point to another.
    equals(other) {
      aextpoint(other);
      const { X: X1, Y: Y1, Z: Z1 } = this;
      const { X: X2, Y: Y2, Z: Z2 } = other;
      const X1Z2 = modP(X1 * Z2);
      const X2Z1 = modP(X2 * Z1);
      const Y1Z2 = modP(Y1 * Z2);
      const Y2Z1 = modP(Y2 * Z1);
      return X1Z2 === X2Z1 && Y1Z2 === Y2Z1;
    }
    is0() {
      return this.equals(Point.ZERO);
    }
    negate() {
      return new Point(modP(-this.X), this.Y, this.Z, modP(-this.T));
    }
    // Fast algo for doubling Extended Point.
    // https://hyperelliptic.org/EFD/g1p/auto-twisted-extended.html#doubling-dbl-2008-hwcd
    // Cost: 4M + 4S + 1*a + 6add + 1*2.
    double() {
      const { a } = CURVE;
      const { X: X1, Y: Y1, Z: Z1 } = this;
      const A = modP(X1 * X1);
      const B = modP(Y1 * Y1);
      const C = modP(_2n2 * modP(Z1 * Z1));
      const D = modP(a * A);
      const x1y1 = X1 + Y1;
      const E = modP(modP(x1y1 * x1y1) - A - B);
      const G = D + B;
      const F = G - C;
      const H = D - B;
      const X3 = modP(E * F);
      const Y3 = modP(G * H);
      const T3 = modP(E * H);
      const Z3 = modP(F * G);
      return new Point(X3, Y3, Z3, T3);
    }
    // Fast algo for adding 2 Extended Points.
    // https://hyperelliptic.org/EFD/g1p/auto-twisted-extended.html#addition-add-2008-hwcd
    // Cost: 9M + 1*a + 1*d + 7add.
    add(other) {
      aextpoint(other);
      const { a, d } = CURVE;
      const { X: X1, Y: Y1, Z: Z1, T: T1 } = this;
      const { X: X2, Y: Y2, Z: Z2, T: T2 } = other;
      const A = modP(X1 * X2);
      const B = modP(Y1 * Y2);
      const C = modP(T1 * d * T2);
      const D = modP(Z1 * Z2);
      const E = modP((X1 + Y1) * (X2 + Y2) - A - B);
      const F = D - C;
      const G = D + C;
      const H = modP(B - a * A);
      const X3 = modP(E * F);
      const Y3 = modP(G * H);
      const T3 = modP(E * H);
      const Z3 = modP(F * G);
      return new Point(X3, Y3, Z3, T3);
    }
    subtract(other) {
      return this.add(other.negate());
    }
    // Constant-time multiplication.
    multiply(scalar) {
      if (!Fn2.isValidNot0(scalar))
        throw new Error("invalid scalar: expected 1 <= sc < curve.n");
      const { p, f } = wnaf.cached(this, scalar, (p2) => normalizeZ(Point, p2));
      return normalizeZ(Point, [p, f])[0];
    }
    // Non-constant-time multiplication. Uses double-and-add algorithm.
    // It's faster, but should only be used when you don't care about
    // an exposed private key e.g. sig verification.
    // Does NOT allow scalars higher than CURVE.n.
    // Accepts optional accumulator to merge with multiply (important for sparse scalars)
    multiplyUnsafe(scalar, acc = Point.ZERO) {
      if (!Fn2.isValid(scalar))
        throw new Error("invalid scalar: expected 0 <= sc < curve.n");
      if (scalar === _0n4)
        return Point.ZERO;
      if (this.is0() || scalar === _1n4)
        return this;
      return wnaf.unsafe(this, scalar, (p) => normalizeZ(Point, p), acc);
    }
    // Checks if point is of small order.
    // If you add something to small order point, you will have "dirty"
    // point with torsion component.
    // Multiplies point by cofactor and checks if the result is 0.
    isSmallOrder() {
      return this.multiplyUnsafe(cofactor).is0();
    }
    // Multiplies point by curve order and checks if the result is 0.
    // Returns `false` is the point is dirty.
    isTorsionFree() {
      return wnaf.unsafe(this, CURVE.n).is0();
    }
    // Converts Extended point to default (x, y) coordinates.
    // Can accept precomputed Z^-1 - for example, from invertBatch.
    toAffine(invertedZ) {
      return toAffineMemo(this, invertedZ);
    }
    clearCofactor() {
      if (cofactor === _1n4)
        return this;
      return this.multiplyUnsafe(cofactor);
    }
    toBytes() {
      const { x, y } = this.toAffine();
      const bytes = Fp2.toBytes(y);
      bytes[bytes.length - 1] |= x & _1n4 ? 128 : 0;
      return bytes;
    }
    toHex() {
      return bytesToHex(this.toBytes());
    }
    toString() {
      return `<Point ${this.is0() ? "ZERO" : this.toHex()}>`;
    }
    // TODO: remove
    get ex() {
      return this.X;
    }
    get ey() {
      return this.Y;
    }
    get ez() {
      return this.Z;
    }
    get et() {
      return this.T;
    }
    static normalizeZ(points) {
      return normalizeZ(Point, points);
    }
    static msm(points, scalars) {
      return pippenger(Point, Fn2, points, scalars);
    }
    _setWindowSize(windowSize) {
      this.precompute(windowSize);
    }
    toRawBytes() {
      return this.toBytes();
    }
  }
  Point.BASE = new Point(CURVE.Gx, CURVE.Gy, _1n4, modP(CURVE.Gx * CURVE.Gy));
  Point.ZERO = new Point(_0n4, _1n4, _1n4, _0n4);
  Point.Fp = Fp2;
  Point.Fn = Fn2;
  const wnaf = new wNAF(Point, Fn2.BITS);
  Point.BASE.precompute(8);
  return Point;
}
var PrimeEdwardsPoint = class {
  constructor(ep) {
    this.ep = ep;
  }
  // Static methods that must be implemented by subclasses
  static fromBytes(_bytes) {
    notImplemented();
  }
  static fromHex(_hex) {
    notImplemented();
  }
  get x() {
    return this.toAffine().x;
  }
  get y() {
    return this.toAffine().y;
  }
  // Common implementations
  clearCofactor() {
    return this;
  }
  assertValidity() {
    this.ep.assertValidity();
  }
  toAffine(invertedZ) {
    return this.ep.toAffine(invertedZ);
  }
  toHex() {
    return bytesToHex(this.toBytes());
  }
  toString() {
    return this.toHex();
  }
  isTorsionFree() {
    return true;
  }
  isSmallOrder() {
    return false;
  }
  add(other) {
    this.assertSame(other);
    return this.init(this.ep.add(other.ep));
  }
  subtract(other) {
    this.assertSame(other);
    return this.init(this.ep.subtract(other.ep));
  }
  multiply(scalar) {
    return this.init(this.ep.multiply(scalar));
  }
  multiplyUnsafe(scalar) {
    return this.init(this.ep.multiplyUnsafe(scalar));
  }
  double() {
    return this.init(this.ep.double());
  }
  negate() {
    return this.init(this.ep.negate());
  }
  precompute(windowSize, isLazy) {
    return this.init(this.ep.precompute(windowSize, isLazy));
  }
  /** @deprecated use `toBytes` */
  toRawBytes() {
    return this.toBytes();
  }
};
function eddsa(Point, cHash, eddsaOpts = {}) {
  if (typeof cHash !== "function")
    throw new Error('"hash" function param is required');
  _validateObject(eddsaOpts, {}, {
    adjustScalarBytes: "function",
    randomBytes: "function",
    domain: "function",
    prehash: "function",
    mapToCurve: "function"
  });
  const { prehash } = eddsaOpts;
  const { BASE, Fp: Fp2, Fn: Fn2 } = Point;
  const randomBytes2 = eddsaOpts.randomBytes || randomBytes;
  const adjustScalarBytes2 = eddsaOpts.adjustScalarBytes || ((bytes) => bytes);
  const domain = eddsaOpts.domain || ((data, ctx, phflag) => {
    _abool2(phflag, "phflag");
    if (ctx.length || phflag)
      throw new Error("Contexts/pre-hash are not supported");
    return data;
  });
  function modN_LE(hash2) {
    return Fn2.create(bytesToNumberLE(hash2));
  }
  function getPrivateScalar(key) {
    const len = lengths.secretKey;
    key = ensureBytes("private key", key, len);
    const hashed = ensureBytes("hashed private key", cHash(key), 2 * len);
    const head = adjustScalarBytes2(hashed.slice(0, len));
    const prefix = hashed.slice(len, 2 * len);
    const scalar = modN_LE(head);
    return { head, prefix, scalar };
  }
  function getExtendedPublicKey(secretKey) {
    const { head, prefix, scalar } = getPrivateScalar(secretKey);
    const point = BASE.multiply(scalar);
    const pointBytes = point.toBytes();
    return { head, prefix, scalar, point, pointBytes };
  }
  function getPublicKey(secretKey) {
    return getExtendedPublicKey(secretKey).pointBytes;
  }
  function hashDomainToScalar(context = Uint8Array.of(), ...msgs) {
    const msg = concatBytes(...msgs);
    return modN_LE(cHash(domain(msg, ensureBytes("context", context), !!prehash)));
  }
  function sign(msg, secretKey, options = {}) {
    msg = ensureBytes("message", msg);
    if (prehash)
      msg = prehash(msg);
    const { prefix, scalar, pointBytes } = getExtendedPublicKey(secretKey);
    const r = hashDomainToScalar(options.context, prefix, msg);
    const R = BASE.multiply(r).toBytes();
    const k = hashDomainToScalar(options.context, R, pointBytes, msg);
    const s = Fn2.create(r + k * scalar);
    if (!Fn2.isValid(s))
      throw new Error("sign failed: invalid s");
    const rs = concatBytes(R, Fn2.toBytes(s));
    return _abytes2(rs, lengths.signature, "result");
  }
  const verifyOpts = { zip215: true };
  function verify(sig, msg, publicKey, options = verifyOpts) {
    const { context, zip215 } = options;
    const len = lengths.signature;
    sig = ensureBytes("signature", sig, len);
    msg = ensureBytes("message", msg);
    publicKey = ensureBytes("publicKey", publicKey, lengths.publicKey);
    if (zip215 !== void 0)
      _abool2(zip215, "zip215");
    if (prehash)
      msg = prehash(msg);
    const mid = len / 2;
    const r = sig.subarray(0, mid);
    const s = bytesToNumberLE(sig.subarray(mid, len));
    let A, R, SB;
    try {
      A = Point.fromBytes(publicKey, zip215);
      R = Point.fromBytes(r, zip215);
      SB = BASE.multiplyUnsafe(s);
    } catch (error) {
      return false;
    }
    if (!zip215 && A.isSmallOrder())
      return false;
    const k = hashDomainToScalar(context, R.toBytes(), A.toBytes(), msg);
    const RkA = R.add(A.multiplyUnsafe(k));
    return RkA.subtract(SB).clearCofactor().is0();
  }
  const _size = Fp2.BYTES;
  const lengths = {
    secretKey: _size,
    publicKey: _size,
    signature: 2 * _size,
    seed: _size
  };
  function randomSecretKey(seed = randomBytes2(lengths.seed)) {
    return _abytes2(seed, lengths.seed, "seed");
  }
  function keygen(seed) {
    const secretKey = utils.randomSecretKey(seed);
    return { secretKey, publicKey: getPublicKey(secretKey) };
  }
  function isValidSecretKey(key) {
    return isBytes(key) && key.length === Fn2.BYTES;
  }
  function isValidPublicKey(key, zip215) {
    try {
      return !!Point.fromBytes(key, zip215);
    } catch (error) {
      return false;
    }
  }
  const utils = {
    getExtendedPublicKey,
    randomSecretKey,
    isValidSecretKey,
    isValidPublicKey,
    /**
     * Converts ed public key to x public key. Uses formula:
     * - ed25519:
     *   - `(u, v) = ((1+y)/(1-y), sqrt(-486664)*u/x)`
     *   - `(x, y) = (sqrt(-486664)*u/v, (u-1)/(u+1))`
     * - ed448:
     *   - `(u, v) = ((y-1)/(y+1), sqrt(156324)*u/x)`
     *   - `(x, y) = (sqrt(156324)*u/v, (1+u)/(1-u))`
     */
    toMontgomery(publicKey) {
      const { y } = Point.fromBytes(publicKey);
      const size = lengths.publicKey;
      const is25519 = size === 32;
      if (!is25519 && size !== 57)
        throw new Error("only defined for 25519 and 448");
      const u = is25519 ? Fp2.div(_1n4 + y, _1n4 - y) : Fp2.div(y - _1n4, y + _1n4);
      return Fp2.toBytes(u);
    },
    toMontgomerySecret(secretKey) {
      const size = lengths.secretKey;
      _abytes2(secretKey, size);
      const hashed = cHash(secretKey.subarray(0, size));
      return adjustScalarBytes2(hashed).subarray(0, size);
    },
    /** @deprecated */
    randomPrivateKey: randomSecretKey,
    /** @deprecated */
    precompute(windowSize = 8, point = Point.BASE) {
      return point.precompute(windowSize, false);
    }
  };
  return Object.freeze({
    keygen,
    getPublicKey,
    sign,
    verify,
    utils,
    Point,
    lengths
  });
}
function _eddsa_legacy_opts_to_new(c) {
  const CURVE = {
    a: c.a,
    d: c.d,
    p: c.Fp.ORDER,
    n: c.n,
    h: c.h,
    Gx: c.Gx,
    Gy: c.Gy
  };
  const Fp2 = c.Fp;
  const Fn2 = Field(CURVE.n, c.nBitLength, true);
  const curveOpts = { Fp: Fp2, Fn: Fn2, uvRatio: c.uvRatio };
  const eddsaOpts = {
    randomBytes: c.randomBytes,
    adjustScalarBytes: c.adjustScalarBytes,
    domain: c.domain,
    prehash: c.prehash,
    mapToCurve: c.mapToCurve
  };
  return { CURVE, curveOpts, hash: c.hash, eddsaOpts };
}
function _eddsa_new_output_to_legacy(c, eddsa2) {
  const Point = eddsa2.Point;
  const legacy = Object.assign({}, eddsa2, {
    ExtendedPoint: Point,
    CURVE: c,
    nBitLength: Point.Fn.BITS,
    nByteLength: Point.Fn.BYTES
  });
  return legacy;
}
function twistedEdwards(c) {
  const { CURVE, curveOpts, hash: hash2, eddsaOpts } = _eddsa_legacy_opts_to_new(c);
  const Point = edwards(CURVE, curveOpts);
  const EDDSA = eddsa(Point, hash2, eddsaOpts);
  return _eddsa_new_output_to_legacy(c, EDDSA);
}

// node_modules/@noble/curves/esm/abstract/montgomery.js
var _0n5 = BigInt(0);
var _1n5 = BigInt(1);
var _2n3 = BigInt(2);
function validateOpts(curve) {
  _validateObject(curve, {
    adjustScalarBytes: "function",
    powPminus2: "function"
  });
  return Object.freeze({ ...curve });
}
function montgomery(curveDef) {
  const CURVE = validateOpts(curveDef);
  const { P, type, adjustScalarBytes: adjustScalarBytes2, powPminus2, randomBytes: rand } = CURVE;
  const is25519 = type === "x25519";
  if (!is25519 && type !== "x448")
    throw new Error("invalid type");
  const randomBytes_ = rand || randomBytes;
  const montgomeryBits = is25519 ? 255 : 448;
  const fieldLen = is25519 ? 32 : 56;
  const Gu = is25519 ? BigInt(9) : BigInt(5);
  const a24 = is25519 ? BigInt(121665) : BigInt(39081);
  const minScalar = is25519 ? _2n3 ** BigInt(254) : _2n3 ** BigInt(447);
  const maxAdded = is25519 ? BigInt(8) * _2n3 ** BigInt(251) - _1n5 : BigInt(4) * _2n3 ** BigInt(445) - _1n5;
  const maxScalar = minScalar + maxAdded + _1n5;
  const modP = (n) => mod(n, P);
  const GuBytes = encodeU(Gu);
  function encodeU(u) {
    return numberToBytesLE(modP(u), fieldLen);
  }
  function decodeU(u) {
    const _u = ensureBytes("u coordinate", u, fieldLen);
    if (is25519)
      _u[31] &= 127;
    return modP(bytesToNumberLE(_u));
  }
  function decodeScalar(scalar) {
    return bytesToNumberLE(adjustScalarBytes2(ensureBytes("scalar", scalar, fieldLen)));
  }
  function scalarMult(scalar, u) {
    const pu = montgomeryLadder(decodeU(u), decodeScalar(scalar));
    if (pu === _0n5)
      throw new Error("invalid private or public key received");
    return encodeU(pu);
  }
  function scalarMultBase(scalar) {
    return scalarMult(scalar, GuBytes);
  }
  function cswap(swap, x_2, x_3) {
    const dummy = modP(swap * (x_2 - x_3));
    x_2 = modP(x_2 - dummy);
    x_3 = modP(x_3 + dummy);
    return { x_2, x_3 };
  }
  function montgomeryLadder(u, scalar) {
    aInRange("u", u, _0n5, P);
    aInRange("scalar", scalar, minScalar, maxScalar);
    const k = scalar;
    const x_1 = u;
    let x_2 = _1n5;
    let z_2 = _0n5;
    let x_3 = u;
    let z_3 = _1n5;
    let swap = _0n5;
    for (let t = BigInt(montgomeryBits - 1); t >= _0n5; t--) {
      const k_t = k >> t & _1n5;
      swap ^= k_t;
      ({ x_2, x_3 } = cswap(swap, x_2, x_3));
      ({ x_2: z_2, x_3: z_3 } = cswap(swap, z_2, z_3));
      swap = k_t;
      const A = x_2 + z_2;
      const AA = modP(A * A);
      const B = x_2 - z_2;
      const BB = modP(B * B);
      const E = AA - BB;
      const C = x_3 + z_3;
      const D = x_3 - z_3;
      const DA = modP(D * A);
      const CB = modP(C * B);
      const dacb = DA + CB;
      const da_cb = DA - CB;
      x_3 = modP(dacb * dacb);
      z_3 = modP(x_1 * modP(da_cb * da_cb));
      x_2 = modP(AA * BB);
      z_2 = modP(E * (AA + modP(a24 * E)));
    }
    ({ x_2, x_3 } = cswap(swap, x_2, x_3));
    ({ x_2: z_2, x_3: z_3 } = cswap(swap, z_2, z_3));
    const z2 = powPminus2(z_2);
    return modP(x_2 * z2);
  }
  const lengths = {
    secretKey: fieldLen,
    publicKey: fieldLen,
    seed: fieldLen
  };
  const randomSecretKey = (seed = randomBytes_(fieldLen)) => {
    abytes(seed, lengths.seed);
    return seed;
  };
  function keygen(seed) {
    const secretKey = randomSecretKey(seed);
    return { secretKey, publicKey: scalarMultBase(secretKey) };
  }
  const utils = {
    randomSecretKey,
    randomPrivateKey: randomSecretKey
  };
  return {
    keygen,
    getSharedSecret: (secretKey, publicKey) => scalarMult(secretKey, publicKey),
    getPublicKey: (secretKey) => scalarMultBase(secretKey),
    scalarMult,
    scalarMultBase,
    utils,
    GuBytes: GuBytes.slice(),
    lengths
  };
}

// node_modules/@noble/curves/esm/ed25519.js
var _0n6 = /* @__PURE__ */ BigInt(0);
var _1n6 = BigInt(1);
var _2n4 = BigInt(2);
var _3n2 = BigInt(3);
var _5n2 = BigInt(5);
var _8n3 = BigInt(8);
var ed25519_CURVE_p = BigInt("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed");
var ed25519_CURVE = /* @__PURE__ */ (() => ({
  p: ed25519_CURVE_p,
  n: BigInt("0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed"),
  h: _8n3,
  a: BigInt("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffec"),
  d: BigInt("0x52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3"),
  Gx: BigInt("0x216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a"),
  Gy: BigInt("0x6666666666666666666666666666666666666666666666666666666666666658")
}))();
function ed25519_pow_2_252_3(x) {
  const _10n = BigInt(10), _20n = BigInt(20), _40n = BigInt(40), _80n = BigInt(80);
  const P = ed25519_CURVE_p;
  const x2 = x * x % P;
  const b2 = x2 * x % P;
  const b4 = pow2(b2, _2n4, P) * b2 % P;
  const b5 = pow2(b4, _1n6, P) * x % P;
  const b10 = pow2(b5, _5n2, P) * b5 % P;
  const b20 = pow2(b10, _10n, P) * b10 % P;
  const b40 = pow2(b20, _20n, P) * b20 % P;
  const b80 = pow2(b40, _40n, P) * b40 % P;
  const b160 = pow2(b80, _80n, P) * b80 % P;
  const b240 = pow2(b160, _80n, P) * b80 % P;
  const b250 = pow2(b240, _10n, P) * b10 % P;
  const pow_p_5_8 = pow2(b250, _2n4, P) * x % P;
  return { pow_p_5_8, b2 };
}
function adjustScalarBytes(bytes) {
  bytes[0] &= 248;
  bytes[31] &= 127;
  bytes[31] |= 64;
  return bytes;
}
var ED25519_SQRT_M1 = /* @__PURE__ */ BigInt("19681161376707505956807079304988542015446066515923890162744021073123829784752");
function uvRatio(u, v) {
  const P = ed25519_CURVE_p;
  const v3 = mod(v * v * v, P);
  const v7 = mod(v3 * v3 * v, P);
  const pow = ed25519_pow_2_252_3(u * v7).pow_p_5_8;
  let x = mod(u * v3 * pow, P);
  const vx2 = mod(v * x * x, P);
  const root1 = x;
  const root2 = mod(x * ED25519_SQRT_M1, P);
  const useRoot1 = vx2 === u;
  const useRoot2 = vx2 === mod(-u, P);
  const noRoot = vx2 === mod(-u * ED25519_SQRT_M1, P);
  if (useRoot1)
    x = root1;
  if (useRoot2 || noRoot)
    x = root2;
  if (isNegativeLE(x, P))
    x = mod(-x, P);
  return { isValid: useRoot1 || useRoot2, value: x };
}
var Fp = /* @__PURE__ */ (() => Field(ed25519_CURVE.p, { isLE: true }))();
var Fn = /* @__PURE__ */ (() => Field(ed25519_CURVE.n, { isLE: true }))();
var ed25519Defaults = /* @__PURE__ */ (() => ({
  ...ed25519_CURVE,
  Fp,
  hash: sha512,
  adjustScalarBytes,
  // dom2
  // Ratio of u to v. Allows us to combine inversion and square root. Uses algo from RFC8032 5.1.3.
  // Constant-time, u/√v
  uvRatio
}))();
var ed25519 = /* @__PURE__ */ (() => twistedEdwards(ed25519Defaults))();
var x25519 = /* @__PURE__ */ (() => {
  const P = Fp.ORDER;
  return montgomery({
    P,
    type: "x25519",
    powPminus2: (x) => {
      const { pow_p_5_8, b2 } = ed25519_pow_2_252_3(x);
      return mod(pow2(pow_p_5_8, _3n2, P) * b2, P);
    },
    adjustScalarBytes
  });
})();
var SQRT_M1 = ED25519_SQRT_M1;
var SQRT_AD_MINUS_ONE = /* @__PURE__ */ BigInt("25063068953384623474111414158702152701244531502492656460079210482610430750235");
var INVSQRT_A_MINUS_D = /* @__PURE__ */ BigInt("54469307008909316920995813868745141605393597292927456921205312896311721017578");
var ONE_MINUS_D_SQ = /* @__PURE__ */ BigInt("1159843021668779879193775521855586647937357759715417654439879720876111806838");
var D_MINUS_ONE_SQ = /* @__PURE__ */ BigInt("40440834346308536858101042469323190826248399146238708352240133220865137265952");
var invertSqrt = (number) => uvRatio(_1n6, number);
var MAX_255B = /* @__PURE__ */ BigInt("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
var bytes255ToNumberLE = (bytes) => ed25519.Point.Fp.create(bytesToNumberLE(bytes) & MAX_255B);
function calcElligatorRistrettoMap(r0) {
  const { d } = ed25519_CURVE;
  const P = ed25519_CURVE_p;
  const mod2 = (n) => Fp.create(n);
  const r = mod2(SQRT_M1 * r0 * r0);
  const Ns = mod2((r + _1n6) * ONE_MINUS_D_SQ);
  let c = BigInt(-1);
  const D = mod2((c - d * r) * mod2(r + d));
  let { isValid: Ns_D_is_sq, value: s } = uvRatio(Ns, D);
  let s_ = mod2(s * r0);
  if (!isNegativeLE(s_, P))
    s_ = mod2(-s_);
  if (!Ns_D_is_sq)
    s = s_;
  if (!Ns_D_is_sq)
    c = r;
  const Nt = mod2(c * (r - _1n6) * D_MINUS_ONE_SQ - D);
  const s2 = s * s;
  const W0 = mod2((s + s) * D);
  const W1 = mod2(Nt * SQRT_AD_MINUS_ONE);
  const W2 = mod2(_1n6 - s2);
  const W3 = mod2(_1n6 + s2);
  return new ed25519.Point(mod2(W0 * W3), mod2(W2 * W1), mod2(W1 * W3), mod2(W0 * W2));
}
function ristretto255_map(bytes) {
  abytes(bytes, 64);
  const r1 = bytes255ToNumberLE(bytes.subarray(0, 32));
  const R1 = calcElligatorRistrettoMap(r1);
  const r2 = bytes255ToNumberLE(bytes.subarray(32, 64));
  const R2 = calcElligatorRistrettoMap(r2);
  return new _RistrettoPoint(R1.add(R2));
}
var _RistrettoPoint = class __RistrettoPoint extends PrimeEdwardsPoint {
  constructor(ep) {
    super(ep);
  }
  static fromAffine(ap) {
    return new __RistrettoPoint(ed25519.Point.fromAffine(ap));
  }
  assertSame(other) {
    if (!(other instanceof __RistrettoPoint))
      throw new Error("RistrettoPoint expected");
  }
  init(ep) {
    return new __RistrettoPoint(ep);
  }
  /** @deprecated use `import { ristretto255_hasher } from '@noble/curves/ed25519.js';` */
  static hashToCurve(hex) {
    return ristretto255_map(ensureBytes("ristrettoHash", hex, 64));
  }
  static fromBytes(bytes) {
    abytes(bytes, 32);
    const { a, d } = ed25519_CURVE;
    const P = ed25519_CURVE_p;
    const mod2 = (n) => Fp.create(n);
    const s = bytes255ToNumberLE(bytes);
    if (!equalBytes(Fp.toBytes(s), bytes) || isNegativeLE(s, P))
      throw new Error("invalid ristretto255 encoding 1");
    const s2 = mod2(s * s);
    const u1 = mod2(_1n6 + a * s2);
    const u2 = mod2(_1n6 - a * s2);
    const u1_2 = mod2(u1 * u1);
    const u2_2 = mod2(u2 * u2);
    const v = mod2(a * d * u1_2 - u2_2);
    const { isValid, value: I } = invertSqrt(mod2(v * u2_2));
    const Dx = mod2(I * u2);
    const Dy = mod2(I * Dx * v);
    let x = mod2((s + s) * Dx);
    if (isNegativeLE(x, P))
      x = mod2(-x);
    const y = mod2(u1 * Dy);
    const t = mod2(x * y);
    if (!isValid || isNegativeLE(t, P) || y === _0n6)
      throw new Error("invalid ristretto255 encoding 2");
    return new __RistrettoPoint(new ed25519.Point(x, y, _1n6, t));
  }
  /**
   * Converts ristretto-encoded string to ristretto point.
   * Described in [RFC9496](https://www.rfc-editor.org/rfc/rfc9496#name-decode).
   * @param hex Ristretto-encoded 32 bytes. Not every 32-byte string is valid ristretto encoding
   */
  static fromHex(hex) {
    return __RistrettoPoint.fromBytes(ensureBytes("ristrettoHex", hex, 32));
  }
  static msm(points, scalars) {
    return pippenger(__RistrettoPoint, ed25519.Point.Fn, points, scalars);
  }
  /**
   * Encodes ristretto point to Uint8Array.
   * Described in [RFC9496](https://www.rfc-editor.org/rfc/rfc9496#name-encode).
   */
  toBytes() {
    let { X, Y, Z, T } = this.ep;
    const P = ed25519_CURVE_p;
    const mod2 = (n) => Fp.create(n);
    const u1 = mod2(mod2(Z + Y) * mod2(Z - Y));
    const u2 = mod2(X * Y);
    const u2sq = mod2(u2 * u2);
    const { value: invsqrt } = invertSqrt(mod2(u1 * u2sq));
    const D1 = mod2(invsqrt * u1);
    const D2 = mod2(invsqrt * u2);
    const zInv = mod2(D1 * D2 * T);
    let D;
    if (isNegativeLE(T * zInv, P)) {
      let _x = mod2(Y * SQRT_M1);
      let _y = mod2(X * SQRT_M1);
      X = _x;
      Y = _y;
      D = mod2(D1 * INVSQRT_A_MINUS_D);
    } else {
      D = D2;
    }
    if (isNegativeLE(X * zInv, P))
      Y = mod2(-Y);
    let s = mod2((Z - Y) * D);
    if (isNegativeLE(s, P))
      s = mod2(-s);
    return Fp.toBytes(s);
  }
  /**
   * Compares two Ristretto points.
   * Described in [RFC9496](https://www.rfc-editor.org/rfc/rfc9496#name-equals).
   */
  equals(other) {
    this.assertSame(other);
    const { X: X1, Y: Y1 } = this.ep;
    const { X: X2, Y: Y2 } = other.ep;
    const mod2 = (n) => Fp.create(n);
    const one = mod2(X1 * Y2) === mod2(Y1 * X2);
    const two = mod2(Y1 * Y2) === mod2(X1 * X2);
    return one || two;
  }
  is0() {
    return this.equals(__RistrettoPoint.ZERO);
  }
};
_RistrettoPoint.BASE = /* @__PURE__ */ (() => new _RistrettoPoint(ed25519.Point.BASE))();
_RistrettoPoint.ZERO = /* @__PURE__ */ (() => new _RistrettoPoint(ed25519.Point.ZERO))();
_RistrettoPoint.Fp = /* @__PURE__ */ (() => Fp)();
_RistrettoPoint.Fn = /* @__PURE__ */ (() => Fn)();

// src/protected-entry.js
var enc3 = new TextEncoder();
var INFO = "qvault-protected-entry-v1";
var VERSION2 = 1;
var MAX3 = 4096;
var NO_OPEN3 = "This protected password could not be opened.";
async function hkdf(secret, salt, info, length = 32) {
  const material = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info: enc3.encode(info) }, material, length * 8));
}
async function protectedKeys(record, secret) {
  const raw = await profileKeyBytes(record, secret);
  try {
    const privateKey = await hkdf(raw, enc3.encode(record.profileId), INFO);
    return { publicKey: x25519.getPublicKey(privateKey), privateKey };
  } finally {
    raw.fill(0);
  }
}
var sealKey = async (shared, ephemeral, publicKey, usage) => {
  const salt = new Uint8Array(64);
  salt.set(ephemeral);
  salt.set(publicKey, 32);
  const bits = await hkdf(shared, salt, INFO + "/seal");
  try {
    return await crypto.subtle.importKey("raw", bits, "AES-GCM", false, [usage]);
  } finally {
    bits.fill(0);
    shared.fill(0);
  }
};
async function sealPassword(publicKey, password, entryId) {
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== 32) throw Error("Protected entries are not available until the vault is unlocked again.");
  if (typeof password !== "string" || !password || password.length > MAX3) throw Error("A protected entry needs a password");
  const secret = x25519.utils.randomPrivateKey(), ephemeral = x25519.getPublicKey(secret), nonce = crypto.getRandomValues(new Uint8Array(12)), plain2 = enc3.encode(password);
  try {
    const key = await sealKey(x25519.getSharedSecret(secret, publicKey), ephemeral, publicKey, "encrypt"), sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: enc3.encode(INFO + "|" + entryId) }, key, plain2));
    const out = new Uint8Array(1 + 32 + 12 + sealed.length);
    out[0] = VERSION2;
    out.set(ephemeral, 1);
    out.set(nonce, 33);
    out.set(sealed, 45);
    return toBase64(out);
  } finally {
    secret.fill(0);
    plain2.fill(0);
  }
}
async function openPassword(keys, sealed, entryId) {
  let blob;
  try {
    blob = fromBase64(sealed, MAX3 * 4 + 64);
  } catch {
    throw Error(NO_OPEN3);
  }
  if (blob.length < 1 + 32 + 12 + 17 || blob[0] !== VERSION2) throw Error(NO_OPEN3);
  const ephemeral = blob.subarray(1, 33);
  let plain2;
  try {
    const key = await sealKey(x25519.getSharedSecret(keys.privateKey, ephemeral), ephemeral, keys.publicKey, "decrypt");
    plain2 = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: blob.subarray(33, 45), additionalData: enc3.encode(INFO + "|" + entryId) }, key, blob.subarray(45)));
    return new TextDecoder().decode(plain2);
  } catch {
    throw Error(NO_OPEN3);
  } finally {
    plain2?.fill(0);
  }
}

// src/vault-runtime.js
var extras = (e) => ({ ...e?.note ? { note: e.note } : {}, ...e?.totp ? { totp: e.totp } : {} });
var BrowserParticipant = class {
  constructor() {
    this.worker = new Worker(new URL("./engine.js", import.meta.url), { type: "module" });
    this.pending = /* @__PURE__ */ new Map();
    this.next = 1;
    this.closed = false;
    this.worker.onmessage = ({ data: r }) => {
      if (r?.event) {
        try {
          this.onEvent?.(r);
        } catch {
        }
        return;
      }
      const p = this.pending.get(r.id);
      if (!p) return;
      this.pending.delete(r.id);
      clearTimeout(p.timer);
      r.error ? p.reject(Error(r.error)) : p.resolve(r.data);
    };
    this.worker.onerror = () => this.stop();
  }
  call(action, args = {}, timeout = 9e4) {
    return new Promise((resolve, reject) => {
      if (this.closed) return reject(Error("Vault locked"));
      const id = this.next++, timer = setTimeout(() => {
        this.pending.delete(id);
        reject(Error("Service request timed out"));
      }, timeout);
      this.pending.set(id, { resolve, reject, timer });
      this.worker.postMessage({ id, action, ...args });
    });
  }
  stop() {
    this.closed = true;
    this.worker.terminate();
    for (const p of this.pending.values()) {
      clearTimeout(p.timer);
      p.reject(Error("Vault locked"));
    }
    this.pending.clear();
  }
};
function sameOrigin(entry, origin) {
  try {
    return new URL(entry.url).origin === origin && new URL(origin).protocol === "https:";
  } catch {
    return false;
  }
}
var VaultRuntime = class {
  constructor({ store = new ProfileStore(), lease = acquireProfileLease, makePeer = () => new BrowserParticipant(), load = loadCloudVault, save = saveCloudVault, makeTransport = (o) => new SyncTransport(o), makeSync = (o) => new SyncSession(o), now = () => Date.now(), idleMs = 3e5, syncIntervalMs = 2e4, notifications = null, onChange = null, onState = null, onCopied = null } = {}) {
    Object.assign(this, { store, lease, makePeer, load, save, makeTransport, makeSync, now, idleMs, syncIntervalMs, notifications, onChange, onState, onCopied });
    this.reported = false;
    this.peers = [];
    this.entries = [];
    this.epoch = 0;
    this.busy = false;
    this.handle = null;
    this.release = null;
    this.abort = new AbortController();
    this.deadline = 0;
    this.syncState = "locked";
    this.lastSync = 0;
  }
  expire() {
    if (this.handle && this.now() >= this.deadline) this.lock();
  }
  touch() {
    this.deadline = this.now() + this.idleMs;
    clearTimeout(this.timer);
    this.timer = setTimeout(() => this.expire(), this.idleMs);
  }
  lock() {
    this.epoch++;
    this.listening = false;
    this.channel = null;
    this.abort.abort();
    this.abort = new AbortController();
    for (const p of this.peers) p.stop();
    this.peers = [];
    this.apiPeer?.stop();
    this.apiPeer = null;
    this.sync?.close();
    this.sync = null;
    this.entries = [];
    this.sealKey = null;
    this.handle = null;
    this.payload = null;
    this.revision = null;
    this.busy = false;
    this.syncJob = null;
    this.syncState = "locked";
    clearInterval(this.poller);
    clearTimeout(this.timer);
    this.release?.();
    this.release = null;
    this.report(false);
    return { unlocked: false };
  }
  report(unlocked) {
    if (unlocked === this.reported) return;
    this.reported = unlocked;
    try {
      this.onState?.(unlocked);
    } catch {
    }
  }
  check(epoch) {
    if (epoch !== this.epoch) throw Error("Vault locked");
  }
  // Changing which profile this browser works with: the open vault is locked first, and the exclusive session keeps Setup, restore and an unlock elsewhere out while it happens.
  async withProfiles(fn) {
    this.lock();
    let release = null, refused = null;
    for (let attempt = 0; attempt < 20 && !release; attempt++) {
      try {
        release = await this.lease();
      } catch (e) {
        refused = e;
        await new Promise((r) => setTimeout(r, 50));
      }
    }
    if (!release) throw refused;
    try {
      await fn();
    } finally {
      release();
    }
    return this.status();
  }
  async status() {
    const record = await this.store.read(), saved = !!record;
    this.expire();
    const listed = await this.store.listProfiles?.();
    return { unlocked: !!this.handle, saved, ...listed ? { profile: (({ id, name }) => ({ id, name }))(listed.profiles.find((p) => p.id === listed.active)), profiles: listed.profiles } : {}, confirmReveal: await this.store.readConfirmReveal?.() ?? true, clipboardClear: await this.store.readClipboardClear?.() ?? true, generator: await this.store.readGenerator?.() ?? { ...GENERATOR_DEFAULT }, lockMinutes: await this.store.readLockMinutes?.() ?? Math.round(this.idleMs / 6e4), auth: "passkey", busy: this.busy && !this.syncJob, syncing: !!this.syncJob, syncState: this.syncState, lastSync: this.lastSync, revision: this.sync?.head?.state.revision ?? this.sync?.payload?.vault?.object ?? null, pending: !!this.sync?.payload?.sync?.pending, conflicts: this.sync?.conflicts?.length || 0, mode: this.sync?.mode || "shared-sync" };
  }
  async mpc(payload, fn, signal, epoch) {
    if (payload.topology === "hosted" || payload.topology === "local") {
      this.check(epoch);
      return fn(this.apiPeer, AbortSignal.any([signal, this.abort.signal]));
    }
    const api = this.apiPeer;
    const active = [];
    try {
      const baseline = await api.call("pending-tasks", { sidecarIds: payload.participants.map((p) => p.sidecarId) }, 3e4);
      this.check(epoch);
      await Promise.all(payload.participants.map(async (state) => {
        const p = this.makePeer();
        this.peers.push(p);
        active.push(p);
        const r = await p.call("start", { credentials: payload.credentials, restore: state, syncSession: true, ignoreTaskIds: baseline.ids, preparationBackend: "rust" });
        this.check(epoch);
        if (r.sidecarId !== state.sidecarId) throw Error("Restored participant changed identity");
      }));
      this.check(epoch);
      return await fn(api, AbortSignal.any([signal, this.abort.signal]));
    } finally {
      for (const p of active) p.stop();
      this.peers = this.peers.filter((p) => !active.includes(p));
    }
  }
  async unlock(secret) {
    if (this.handle) {
      this.touch();
      return { unlocked: true };
    }
    const epoch = this.epoch;
    try {
      const release = await this.lease();
      if (epoch !== this.epoch) {
        release();
        throw Error("Vault locked");
      }
      this.release = release;
      const record = await this.store.read();
      this.check(epoch);
      if (!record) throw Error("No protected profile. Open setup to create and save one.");
      const opened = await openProfile(record, secret);
      this.check(epoch);
      const payload = validateProfilePayload(opened.payload);
      try {
        const pair = await protectedKeys(record, secret);
        pair.privateKey.fill(0);
        this.sealKey = pair.publicKey;
      } catch {
        this.sealKey = null;
      }
      this.check(epoch);
      if (payload.topology === "local") this.apiPeer = new LocalKeyPeer();
      else {
        this.apiPeer = this.makePeer();
        await this.apiPeer.call("observe-start", { credentials: payload.credentials, keyId: payload.keyId }, 15e3);
        this.check(epoch);
        const ready = await this.apiPeer.call("ready", { keyId: payload.keyId, sidecarId: payload.participants[0].sidecarId }, 3e4);
        this.check(epoch);
        if (!ready.ready) throw Error("Saved QKMS key is not ready");
      }
      if (payload.topology === "hosted") {
        const saved = payload.participants[0], baseline = await this.apiPeer.call("pending-tasks", { sidecarIds: [saved.sidecarId] }, 3e4);
        this.check(epoch);
        if (!Array.isArray(baseline?.ids)) throw Error("Could not list pending key tasks");
        const local = this.makePeer();
        this.peers.push(local);
        const started = await local.call("start", { credentials: payload.credentials, restore: saved, hosted: true, syncSession: true, ignoreTaskIds: baseline.ids, preparationBackend: "rust" });
        this.check(epoch);
        if (started.sidecarId !== saved.sidecarId) throw Error("Restored participant changed identity");
      }
      if (payload.topology === "hosted" && payload.participants[0]?.kind === "bls") this.apiPeer = new BlsKeyPeer(this.apiPeer, payload.keyId, { publicKey: blsPublicKey(payload.participants[0]) });
      const deviceId = await this.store.getDeviceId();
      this.check(epoch);
      const transport = this.makeTransport({ credentials: storageCredentialsFor(payload), profileId: opened.handle.profileId, keyId: payload.keyId, handle: opened.handle });
      let singleDevice = false;
      const storageInfo = storageCredentialsFor(payload), linked = !!(payload.sync?.generation || payload.sync?.pending);
      let known = null;
      try {
        known = await this.store.readCapability?.();
      } catch {
      }
      this.check(epoch);
      const age = known ? this.now() - known.checkedAt : -1, fresh = known && known.profileId === opened.handle.profileId && known.bucket === storageInfo.bucket && known.region === storageInfo.region && age >= 0 && age < (known.mode === "single" ? 864e5 : 36e5);
      if (fresh && known.mode === "shared") transport.verified = true;
      else if (fresh && known.mode === "single" && !linked) singleDevice = true;
      else {
        try {
          await transport.verify(this.abort.signal);
          this.check(epoch);
        } catch (e) {
          this.check(epoch);
          if (!(e instanceof SyncUnavailable)) throw e;
          if (linked) throw Error("Cloud sync is unavailable. This linked profile cannot safely switch to local snapshots. Your saved profile and pending changes are retained.");
          singleDevice = true;
        }
        try {
          await this.store.writeCapability?.({ profileId: opened.handle.profileId, bucket: storageInfo.bucket, region: storageInfo.region, mode: singleDevice ? "single" : "shared", checkedAt: this.now() });
        } catch {
        }
        this.check(epoch);
      }
      const cache = typeof this.store.readSnapshotCache === "function" ? { get: (object) => this.store.readSnapshotCache(object), put: (object, text) => this.store.writeSnapshotCache(object, text) } : void 0;
      this.sync = (singleDevice ? (o) => new SingleDeviceSession(o) : this.makeSync)({ transport, cache, store: this.store, recordRevision: record.revision, handle: opened.handle, payload, deviceId, peer: this.apiPeer, load: this.load, save: this.save, signal: this.abort.signal, check: () => this.check(epoch), onLost: () => {
        if (epoch === this.epoch) this.lock();
      }, withMpc: (fn, signal) => this.mpc(payload, fn, signal, epoch) });
      this.syncState = "checking";
      await this.sync.init();
      this.check(epoch);
      const minutes = await this.store.readLockMinutes?.();
      this.check(epoch);
      if (minutes) this.idleMs = minutes * 6e4;
      this.handle = opened.handle;
      this.adoptSync();
      this.touch();
      this.poller = setInterval(() => {
        if (!this.listening) this.background();
      }, this.syncIntervalMs);
      this.report(true);
      if (this.notifications) {
        this.channel = this.notifications({ cache: { read: () => this.store.value("notification-binding"), write: (value) => this.store.put("notification-binding", value) }, credentials: storageInfo, profileId: opened.handle.profileId, deviceId, signal: this.abort.signal });
        void this.channel.listen(async () => {
          this.check(epoch);
          if (this.syncJob) await this.syncJob;
          this.check(epoch);
          if (this.busy) throw Error("Vault operation in progress");
          const refresh = this.background();
          if (!refresh) throw Error("Vault locked");
          await refresh;
        }, (ready) => {
          if (epoch === this.epoch) this.listening = ready;
        });
      }
      return { unlocked: true };
    } catch (e) {
      if (epoch === this.epoch) this.lock();
      throw e;
    }
  }
  adoptSync() {
    this.entries = this.sync.entries;
    this.payload = this.sync.payload;
    this.revision = this.sync.recordRevision;
    this.lastSync = this.now();
    this.syncState = this.sync.mode === "single-device" ? "Single-computer mode \xB7 cloud snapshots saved \xB7 automatic sync unavailable" : this.sync.conflicts?.length ? "conflict-copies-preserved" : "synced";
  }
  async performSync() {
    const previous = this.sync.head?.state.revision ?? this.payload.vault?.object;
    this.syncState = "checking";
    await this.sync.sync();
    this.adoptSync();
    if (previous !== (this.sync.head?.state.revision ?? this.payload.vault?.object)) this.onChange?.();
  }
  background() {
    this.expire();
    if (!this.handle || this.busy) return;
    const epoch = this.epoch;
    this.busy = true;
    const refresh = this.performSync();
    const job = refresh.catch((e) => {
      if (epoch === this.epoch) this.syncState = e.message;
    }).finally(() => {
      if (epoch === this.epoch) {
        this.busy = false;
        if (this.syncJob === job) this.syncJob = null;
      }
    });
    this.syncJob = job;
    return refresh;
  }
  async commit(entries, base = this.entries) {
    try {
      await this.sync.commit(entries, base);
      this.adoptSync();
      this.touch();
      this.sync.prune?.();
      this.channel?.publish().catch(() => {
      });
      return { saved: true, conflicts: this.sync.conflicts.length, mode: this.sync.mode || "shared-sync" };
    } catch (e) {
      this.syncState = e.message;
      throw Error(e.message + (this.sync?.payload?.sync?.pending ? " Pending changes remain encrypted locally and will retry." : ""));
    }
  }
  // A replaced password is kept with its entry (one step back), so a change that the website refused is not lost.
  // Runs fn after the passkey or recovery key in the request has been proven against the saved profile. fn gets open(sealed,id),
  // which opens a protected password; the private key it needs exists only inside this call.
  async withSecret(m, fn) {
    let prf = null;
    try {
      if (typeof m.prf === "string") prf = fromBase64(m.prf, 64);
      const secret = prf ? { prf } : typeof m.recoveryKey === "string" && m.recoveryKey ? { recoveryKey: m.recoveryKey } : null;
      if (!secret) throw Error("Confirm with your passkey or recovery key");
      const record = await this.store.read();
      await openProfile(record, secret);
      let keys = null;
      const open = async (sealed, id) => {
        keys ??= await protectedKeys(record, secret);
        return openPassword(keys, sealed, id);
      };
      try {
        return await fn(open);
      } finally {
        keys?.privateKey.fill(0);
      }
    } finally {
      prf?.fill(0);
    }
  }
  seal(password, id) {
    return sealPassword(this.sealKey, password, id);
  }
  kept(before, password) {
    if (!before) return {};
    if (before.password && before.password !== password) return { previous: { password: before.password, at: new Date(this.now()).toISOString() } };
    return before.previous ? { previous: before.previous } : {};
  }
  async command(m) {
    this.expire();
    if (m.action === "lock") return this.lock();
    if (m.action === "status") return this.status();
    if (m.action === "set-lock-minutes") {
      await this.store.writeLockMinutes(m.minutes);
      this.idleMs = m.minutes * 6e4;
      if (this.handle) this.touch();
      return this.status();
    }
    if (m.action === "select-profile") return this.withProfiles(() => this.store.selectProfile(m.id));
    if (m.action === "add-profile") return this.withProfiles(() => this.store.addProfile(m.name));
    if (m.action === "rename-profile") return this.withProfiles(() => this.store.renameProfile(m.id, m.name));
    if (m.action === "remove-profile") return this.withProfiles(() => this.store.removeProfile(m.id));
    if (m.action === "copied") {
      const on = (await this.store.readClipboardClear?.() ?? true) && typeof this.onCopied === "function";
      return { clearAfter: on ? this.onCopied()?.clearAfter ?? 30 : 0 };
    }
    if (m.action === "set-clipboard-clear") {
      if (typeof m.value !== "boolean") throw Error("Invalid setting");
      await this.store.writeClipboardClear(m.value);
      return this.status();
    }
    if (m.action === "set-generator") {
      await this.store.writeGenerator(generatorOptions(m.options));
      return this.status();
    }
    if (m.action === "set-confirm-reveal") {
      if (typeof m.value !== "boolean") throw Error("Invalid setting");
      await this.store.writeConfirmReveal(m.value);
      if (!m.value) this.lock();
      return this.status();
    }
    if (this.syncJob) await this.syncJob;
    if (this.busy) throw Error("A vault operation is still running");
    this.busy = true;
    const epoch = this.epoch;
    try {
      if (m.action === "unlock") {
        let prf = null;
        try {
          if (typeof m.prf === "string") prf = fromBase64(m.prf, 64);
          return await this.unlock(prf ? { prf } : { recoveryKey: typeof m.recoveryKey === "string" ? m.recoveryKey : "" });
        } finally {
          prf?.fill(0);
        }
      }
      if (!this.handle) throw Error("Vault locked. Open QVault and unlock it.");
      if (!m.passive) this.touch();
      if (m.action === "sync") {
        await this.performSync();
        return this.status();
      }
      if (m.action === "generate") return { password: generatePassword(m.options !== void 0 ? generatorOptions(m.options) : await this.store.readGenerator?.() ?? void 0) };
      if (["list", "get", "all-entries"].includes(m.action) && !this.listening && this.now() - this.lastSync >= 15e3) await this.performSync();
      const health = ["list", "all-entries"].includes(m.action) ? passwordHealth(this.entries) : null;
      if (m.action === "all-entries") return Promise.all(this.entries.map(async (e) => ({ id: e.id, title: e.title, username: e.username, url: e.url, version: await entryVersion(e), ...e.totp ? { totp: true } : {}, ...e.sealed ? { protected: true } : {}, ...health.get(e.id) })));
      if (m.action === "import") {
        if (!Array.isArray(m.entries) || !m.entries.length) throw Error("Nothing to import");
        if (m.entries.length > 2e3) throw Error("Too many rows to import at once");
        const next = this.entries.map((e) => ({ ...e })), seen = new Set(next.map((e) => {
          try {
            return new URL(e.url).origin + "\n" + e.username;
          } catch {
            return "";
          }
        }));
        let added = 0, skipped = 0, rejected = 0;
        for (const row of m.entries) {
          let site = null;
          try {
            const u = new URL(row?.url);
            if (u.protocol === "https:") site = u.origin;
          } catch {
          }
          if (!site || typeof row.password !== "string" || !row.password || row.password.length > 4096 || typeof row.username !== "string" || row.username.length > 4096 || typeof row.title !== "string") {
            rejected++;
            continue;
          }
          const key = site + "\n" + row.username;
          if (seen.has(key)) {
            skipped++;
            continue;
          }
          seen.add(key);
          let totp;
          try {
            if (typeof row.totp === "string" && row.totp) totp = normalizeTotp(row.totp);
          } catch {
          }
          next.push({ id: crypto.randomUUID(), title: (row.title.trim() || new URL(site).hostname).slice(0, 4096), url: site, username: row.username, password: row.password, ...typeof row.note === "string" && row.note ? { note: row.note.slice(0, 4096) } : {}, ...totp ? { totp } : {} });
          added++;
        }
        if (next.length > 1e3) throw Error("A vault holds at most 1000 entries; this import would make " + next.length + ".");
        if (added) await this.commit(next);
        return { added, skipped, rejected };
      }
      if (m.action === "export") return this.withSecret(m, async (open) => ({ entries: await Promise.all(this.entries.map(async (e) => ({ title: e.title, url: e.url, username: e.username, password: e.sealed ? await open(e.sealed, e.id) : e.password, ...e.note ? { note: e.note } : {}, ...e.totp ? { totp: totpUri(e.totp, e.title, e.username) } : {} }))) }));
      const origin = new URL(m.origin);
      if (origin.protocol !== "https:" || origin.origin !== m.origin) throw Error("An exact HTTPS website is required");
      const find = () => {
        const entry = this.entries.find((e) => e.id === m.id && sameOrigin(e, m.origin));
        if (!entry) throw Error("Entry not found for this website");
        return entry;
      };
      if (m.action === "list") return Promise.all(this.entries.filter((e) => sameOrigin(e, m.origin)).slice(0, 100).map(async (e) => ({ id: e.id, title: e.title, username: e.username, version: await entryVersion(e), ...e.totp ? { totp: true } : {}, ...e.sealed ? { protected: true } : {}, ...health.get(e.id) })));
      if (m.action === "lookalike") return { similar: this.entries.some((e) => sameOrigin(e, m.origin)) ? null : lookalikeOf(m.origin, this.entries.map((e) => e.url)) };
      if (m.action === "get") {
        const { previous, totp, sealed, ...rest } = find(), entry = { ...rest, ...totp ? { hasTotp: true } : {}, ...sealed ? { protected: true } : {} };
        if (m.forEdit === true) return sealed || (await this.store.readConfirmReveal?.() ?? true) ? { ...entry, password: "", passwordHidden: true } : entry;
        if (!sealed) return entry;
        if (typeof m.prf !== "string" && !m.recoveryKey) return { ...entry, password: "", needsPasskey: true };
        return this.withSecret(m, async (open) => ({ ...entry, password: await open(sealed, rest.id) }));
      }
      if (m.action === "totp-code") {
        const entry = find();
        if (!entry.totp) throw Error("This entry has no one-time code");
        return totpCode(entry.totp, this.now());
      }
      if (m.action === "reveal") {
        const entry = find();
        return this.withSecret(m, async (open) => ({ title: entry.title, username: entry.username, password: entry.sealed ? await open(entry.sealed, entry.id) : entry.password, ...entry.previous ? { previous: { password: entry.previous.sealed ? await open(entry.previous.sealed, entry.id) : entry.previous.password, at: entry.previous.at } } : {} }));
      }
      if (m.action === "delete") {
        const entry = find();
        if (m.expectedVersion && m.expectedVersion !== await entryVersion(entry)) throw Error("This entry changed on another device. Refresh and review it before deleting.");
        return await this.commit(this.entries.filter((e) => e.id !== m.id));
      }
      if (m.action === "save-login" || m.action === "check-login") {
        if (typeof m.username !== "string" || typeof m.password !== "string" || !m.password) throw Error("A password is needed to save a login");
        const mine = this.entries.filter((e) => sameOrigin(e, m.origin)), match = m.username && mine.find((e) => e.username === m.username) || mine.find((e) => !e.sealed && e.password === m.password) || (!m.username && mine.length === 1 ? mine[0] : null);
        if (m.action === "check-login" && match?.sealed) return { state: "saved" };
        if (m.action === "check-login") return { state: !match ? "new" : match.password === m.password && (!m.username || match.username === m.username) ? "saved" : "changed" };
        if (match?.sealed) {
          const at = new Date(this.now()).toISOString(), next2 = { id: match.id, title: match.title, url: m.origin, username: m.username || match.username || "", password: "", sealed: await this.seal(m.password, match.id), ...extras(match), previous: { password: "", sealed: match.sealed, at } };
          return { ...await this.commit([...this.entries.filter((e) => e.id !== next2.id), next2]), updated: true };
        }
        const next = { id: match?.id || crypto.randomUUID(), title: match?.title || origin.hostname, url: m.origin, username: m.username || match?.username || "", password: m.password, ...extras(match), ...this.kept(match, m.password) };
        if (match && match.username === next.username && match.password === next.password) return { saved: true, unchanged: true, updated: false };
        return { ...await this.commit([...this.entries.filter((e) => e.id !== next.id), next]), updated: !!match };
      }
      if (m.action === "put") {
        const entry = m.entry;
        if (!entry || typeof entry.title !== "string" || !entry.title.trim() || typeof entry.username !== "string" || typeof entry.password !== "string") throw Error("Enter title, username and password");
        if (m.create && (!m.id || !/^[a-f0-9-]{36}$/.test(m.id))) throw Error("Invalid new entry ID");
        const before = m.id ? this.entries.find((e) => e.id === m.id) : null;
        if (before && !sameOrigin(before, m.origin)) throw Error("Entry belongs to another website");
        if (m.id && !m.create) find();
        let password = entry.password;
        if (m.hiddenPassword === true) {
          if (!before) throw Error("Entry not found for this website");
          if (password === "") password = before.password;
          if (m.base) m = { ...m, base: { ...m.base, password: before.password } };
        }
        let base = this.entries.map((e) => ({ ...e }));
        if (m.base) {
          if (m.base.id !== m.id || !sameOrigin(m.base, m.origin)) throw Error("Invalid edited entry baseline");
          base = base.filter((e) => e.id !== m.id);
          base.push({ id: m.base.id, ...Object.fromEntries(["title", "url", "username", "password"].map((k) => [k, m.base[k]])), ...extras({ note: typeof m.base.note === "string" ? m.base.note : "", totp: before?.totp }), ...before?.sealed ? { sealed: before.sealed } : {} });
        }
        if (entry.note !== void 0 && (typeof entry.note !== "string" || entry.note.length > 4096)) throw Error("The note is too long");
        const note = entry.note === void 0 ? before?.note : entry.note, totp = entry.totp === null ? void 0 : typeof entry.totp === "string" && entry.totp.trim() ? normalizeTotp(entry.totp) : before?.totp;
        const id = m.id || crypto.randomUUID(), was = !!before?.sealed, protect = entry.protect === void 0 ? was : entry.protect === true, typed = entry.password, at = new Date(this.now()).toISOString();
        let secured = {};
        if (entry.protect !== void 0 && typeof entry.protect !== "boolean") throw Error("Invalid entry");
        if (protect) {
          if (typed) secured = { sealed: await this.seal(typed, id), ...was ? { previous: { password: "", sealed: before.sealed, at } } : before?.password && before.password !== typed ? { previous: { password: "", sealed: await this.seal(before.password, id), at } } : {} };
          else if (was) secured = { sealed: before.sealed, ...before.previous ? { previous: before.previous } : {} };
          else {
            if (!before?.password) throw Error("A protected entry needs a password");
            secured = { sealed: await this.seal(before.password, id), ...before.previous?.password ? { previous: { password: "", sealed: await this.seal(before.previous.password, id), at: before.previous.at } } : {} };
          }
          password = "";
        } else if (was) {
          if (!typed) throw Error("To remove the protection, type the password again. Use Show to see it first.");
          password = typed;
        }
        const next = { id, title: entry.title.trim(), url: m.origin, username: entry.username, password, ...extras({ note, totp }), ...protect ? secured : was ? {} : this.kept(before, password) };
        if (m.create) base = base.filter((e) => e.id !== next.id);
        return await this.commit([...this.entries.filter((e) => e.id !== next.id), next], base);
      }
      throw Error("Unsupported vault request");
    } finally {
      if (epoch === this.epoch) this.busy = false;
    }
  }
};

// src/clipboard-clear.js
var CLEAR_AFTER_MS = 3e4;
function clipboardCleaner({ document: document2, setTimer = (f, ms) => setTimeout(f, ms), clearTimer = (id) => clearTimeout(id), delay = CLEAR_AFTER_MS }) {
  let timer = null;
  const clearNow = () => {
    timer = null;
    const field2 = document2.createElement("textarea"), empty = (e) => {
      e.clipboardData.setData("text/plain", "");
      e.preventDefault();
    };
    field2.value = " ";
    document2.body.append(field2);
    document2.addEventListener("copy", empty);
    try {
      field2.select();
      return document2.execCommand("copy") === true;
    } catch {
      return false;
    } finally {
      document2.removeEventListener("copy", empty);
      field2.remove();
    }
  };
  return { schedule() {
    if (timer !== null) clearTimer(timer);
    timer = setTimer(clearNow, delay);
    return { clearAfter: delay / 1e3 };
  }, cancel() {
    if (timer !== null) clearTimer(timer);
    timer = null;
  }, pending: () => timer !== null, clearNow };
}

// src/firefox-background.js
function startFirefoxBackground(browser, { Runtime = VaultRuntime, document: document2 = globalThis.document, window: window2 = globalThis.window } = {}) {
  const cleaner = clipboardCleaner({ document: document2 }), api = {
    runtime: browser.runtime,
    tabs: browser.tabs,
    windows: browser.windows,
    permissions: browser.permissions,
    scripting: browser.scripting,
    action: browser.browserAction
  };
  let broker;
  const changes = typeof window2?.BroadcastChannel === "function" ? new window2.BroadcastChannel("qvault-popup-refresh") : null;
  const vault = new Runtime({ notifications: vaultNotifications, onChange: () => changes?.postMessage("refresh"), onState: (unlocked) => broker?.showLock(unlocked), onCopied: () => cleaner.schedule() });
  broker = createBroker(api, (command) => vault.command(command));
  browser.runtime.onMessage.addListener((message, sender) => Promise.resolve().then(() => broker.handle(message, sender)).then((data) => ({ data }), (e) => ({ error: e instanceof SyntaxError ? "Invalid vault data" : e.message })));
  const refresh = () => {
    broker.enableInline().catch(() => {
    });
    vault.status().then((s) => broker.showLock(s.unlocked, s.saved)).catch(() => {
    });
  };
  browser.runtime.onInstalled.addListener(refresh);
  browser.runtime.onStartup?.addListener(refresh);
  browser.permissions.onAdded?.addListener(() => broker.enableInline().catch(() => {
  }));
  browser.permissions.onRemoved?.addListener(() => broker.enableInline().catch(() => {
  }));
  browser.commands.onCommand.addListener((command) => {
    if (command === "fill-login") broker.shortcut(command).catch(() => {
    });
  });
  browser.idle?.onStateChanged?.addListener((state) => {
    if (state === "locked") vault.lock();
  });
  window2.addEventListener("pagehide", () => {
    vault.lock();
    cleaner.cancel();
    changes?.close();
  });
  refresh();
  return { vault, broker, cleaner };
}
if (globalThis.browser?.runtime?.getBrowserInfo || globalThis.location?.protocol === "safari-web-extension:") startFirefoxBackground(globalThis.browser);
export {
  startFirefoxBackground
};
/*! Bundled license information:

aws4fetch/dist/aws4fetch.esm.mjs:
  (**
   * @license MIT <https://opensource.org/licenses/MIT>
   * @copyright Michael Hart 2024
   *)

@noble/hashes/esm/utils.js:
  (*! noble-hashes - MIT License (c) 2022 Paul Miller (paulmillr.com) *)

@noble/curves/esm/utils.js:
@noble/curves/esm/abstract/modular.js:
@noble/curves/esm/abstract/curve.js:
@noble/curves/esm/abstract/edwards.js:
@noble/curves/esm/abstract/montgomery.js:
@noble/curves/esm/ed25519.js:
  (*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) *)
*/
//# sourceMappingURL=firefox-background.js.map
