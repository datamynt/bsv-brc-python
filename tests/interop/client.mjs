// Drives the reference AuthFetch client against a running server.
// Usage: node client.mjs <sdk module> <base url>   (cases as JSON on argv[4])
// Prints one JSON array: [{ok, status, body, header} | {ok: false, error}]
const [, , sdk, baseUrl, casesJson] = process.argv
const { AuthFetch, PrivateKey, ProtoWallet } = await import(sdk)

const TIMEOUT_MS = 10000 // a rejected reply makes some clients wait forever
const wallet = new ProtoWallet(PrivateKey.fromRandom())
const results = []

for (const group of JSON.parse(casesJson)) {
  // One client per group, so requests in a group reuse one session.
  const client = new AuthFetch(wallet)
  for (const { path, options } of group) {
    let timer
    const timeout = new Promise((resolve, reject) => {
      timer = setTimeout(() => reject(new Error('timed out')), TIMEOUT_MS)
    })
    try {
      const response = await Promise.race([client.fetch(baseUrl + path, options), timeout])
      results.push({
        ok: true,
        status: response.status,
        body: await response.text(),
        header: response.headers.get('x-bsv-example')
      })
    } catch (error) {
      results.push({ ok: false, error: String(error?.message ?? error) })
    } finally {
      clearTimeout(timer)
    }
  }
}

console.log(JSON.stringify(results))
process.exit(0)
