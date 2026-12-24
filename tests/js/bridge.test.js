import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { it as test } from 'mocha'
import vm from 'node:vm'

function bridge(exec) {
  const module = { exports: {} }

  vm.runInNewContext(
    readFileSync(
      new URL('../../www/UltraSecureStorage.js', import.meta.url),
      'utf8'
    ),
    {
      module,
      require(id) {
        assert.equal(id, 'cordova/exec')
        return exec
      }
    }
  )
  return module.exports
}

// Values cross from the vm context, so compare their plain JSON form.
const plain = (value) => JSON.parse(JSON.stringify(value)),
  noCall = () => assert.fail('Unexpected native call'),
  prompt = {
    title: 'Unlock secure data',
    reason: 'Authenticate to access protected secure data'
  }

function recorder(result) {
  const calls = []

  return {
    calls,
    plugin: bridge((success, _failure, service, action, args) => {
      assert.equal(service, 'UltraSecureStorage')
      calls.push([action, plain(args)])
      success(result)
    })
  }
}

test('every storage version uses its own native actions and argument order', async () => {
  const { calls, plugin } = recorder('value')

  await plugin.set('name', 'value')
  await plugin.get('name')
  await plugin.has('name')
  await plugin.remove('name')
  await plugin.clear()
  await plugin.setBiometric('name', 'value')
  await plugin.getBiometric('name')
  await plugin.hasBiometric('name')
  await plugin.removeBiometric('name')
  await plugin.clearBiometric()
  await plugin.setSession('name', 'value')
  await plugin.getSession('name')
  await plugin.hasSession('name')
  await plugin.removeSession('name')
  await plugin.clearSession()

  assert.deepEqual(calls, [
    ['set', ['name', 'value']],
    ['get', ['name']],
    ['has', ['name']],
    ['remove', ['name']],
    ['clear', []],
    ['setBiometric', ['name', 'value', prompt]],
    ['getBiometric', ['name', prompt]],
    ['hasBiometric', ['name']],
    ['removeBiometric', ['name']],
    ['clearBiometric', []],
    ['setSession', ['name', 'value']],
    ['getSession', ['name']],
    ['hasSession', ['name']],
    ['removeSession', ['name']],
    ['clearSession', []]
  ])
})

test('invalid keys and values are rejected before native storage is reached', () => {
  const plugin = bridge(noCall),
    typeError = { name: 'TypeError' }

  for (const key of ['', null, undefined, 1, {}]) {
    for (const action of [
      'get',
      'has',
      'remove',
      'getBiometric',
      'hasBiometric',
      'removeBiometric',
      'getSession',
      'hasSession',
      'removeSession'
    ])
      assert.throws(() => plugin[action](key), typeError, action)

    for (const action of ['set', 'setBiometric', 'setSession'])
      assert.throws(() => plugin[action](key, 'value'), typeError, action)
  }

  for (const value of [null, undefined, 1, {}, new Uint8Array(1)])
    for (const action of ['set', 'setBiometric', 'setSession'])
      assert.throws(() => plugin[action]('name', value), typeError, action)
})

test('an empty string is a value, a missing one is NOT_FOUND', async () => {
  for (const action of ['get', 'getBiometric', 'getSession']) {
    assert.equal(await recorder('').plugin[action]('name'), '')

    for (const missing of [null, undefined])
      await assert.rejects(recorder(missing).plugin[action]('name'), {
        name: 'NotFoundError',
        code: 'NOT_FOUND'
      })
  }
})

test('existence is true only for a native true', async () => {
  for (const action of ['has', 'hasBiometric', 'hasSession']) {
    assert.equal(await recorder(true).plugin[action]('name'), true)

    for (const value of [false, null, undefined, 1, 'true'])
      assert.equal(await recorder(value).plugin[action]('name'), false)
  }
})

test('native failures keep their code and never fall back to another version', async () => {
  for (const action of ['get', 'getBiometric', 'getSession']) {
    const actions = [],
      plugin = bridge((_success, failure, _service, name) => {
        actions.push(name)
        failure({ code: 'SESSION_LOCKED', message: 'Locked' })
      })

    await assert.rejects(plugin[action]('name'), {
      name: 'Error',
      code: 'SESSION_LOCKED',
      message: 'Locked'
    })
    assert.deepEqual(actions, [action])
  }

  await assert.rejects(
    bridge((_success, failure) => failure({ code: 'NOT_FOUND' })).get('name'),
    { name: 'NotFoundError', code: 'NOT_FOUND' }
  )
  await assert.rejects(
    bridge((_success, failure) => failure('plain')).get('name'),
    { message: 'plain' }
  )
  await assert.rejects(bridge((_success, failure) => failure()).get('name'), {
    message: 'Unknown secure storage error'
  })
})

test('writes resolve without a value and only after native success', async () => {
  let finish

  const plugin = bridge((success) => {
      finish = success
    }),
    settled = [],
    pending = plugin.set('name', 'value').then((value) => {
      settled.push(value)
    })

  await new Promise((resolve) => setImmediate(resolve))
  assert.deepEqual(settled, [])
  finish('native detail')
  await pending
  assert.deepEqual(settled, [undefined])
})

test('biometric prompts use given text and safe defaults', async () => {
  const { calls, plugin } = recorder('value')

  await plugin.getBiometric('name', { title: 'Title', reason: 'Reason' })
  await plugin.getBiometric('name', { title: '', reason: 1, extra: true })
  await plugin.unlockSession()

  assert.deepEqual(calls, [
    ['getBiometric', ['name', { title: 'Title', reason: 'Reason' }]],
    ['getBiometric', ['name', prompt]],
    ['unlockSession', [prompt]]
  ])
})

test('session settings keep a lower limit and lock in background by default', async () => {
  const { calls, plugin } = recorder({})

  for (const options of [
    undefined,
    { timeoutMs: 1 },
    { timeoutMs: 2500.9, lockOnBackground: false },
    { timeoutMs: Infinity, lockOnBackground: 0 },
    { timeoutMs: '5000' }
  ])
    await plugin.configureSession(options)

  assert.deepEqual(
    calls.map(([, [settings]]) => settings),
    [
      { timeoutMs: 300000, lockOnBackground: true },
      { timeoutMs: 1000, lockOnBackground: true },
      { timeoutMs: 2500, lockOnBackground: false },
      { timeoutMs: 300000, lockOnBackground: true },
      { timeoutMs: 300000, lockOnBackground: true }
    ]
  )
})

test('state calls reach native without arguments and return its answer', async () => {
  for (const action of ['biometricStatus', 'lockSession', 'sessionState']) {
    const state = { synthetic: action },
      { calls, plugin } = recorder(state)

    assert.equal(await plugin[action](), state)
    assert.deepEqual(calls, [[action, []]])
  }
})
