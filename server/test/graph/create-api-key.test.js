const crypto = require('crypto')
const jwt = require('jsonwebtoken')

/* global WIKI */

const groups = {
  1: { id: 1, permissions: ['manage:system'] },
  3: { id: 3, permissions: ['read:pages'] },
  4: { id: 4, permissions: ['read:pages', 'manage:system'] },
  5: { id: 5, permissions: ['read:pages', 'manage:users'] }
}

const passphrase = 'test'
const { privateKey } = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'pkcs1', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs1', format: 'pem', cipher: 'aes-256-cbc', passphrase }
})

describe('graph/resolvers/authentication/createApiKey', () => {
  let createApiKey
  let insert

  beforeAll(() => {
    global.WIKI = {
      Error: {},
      config: {
        auth: { audience: 'urn:wiki.js' },
        certs: { private: privateKey },
        sessionSecret: passphrase
      },
      events: { outbound: { emit: jest.fn() } },
      logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn() },
      cache: {},
      models: {}
    }
    jest.doMock('../../core/cache', () => ({ init: () => ({}) }))
    WIKI.auth = require('../../core/auth')
    WIKI.auth.reloadApiKeys = jest.fn()
    WIKI.models.groups = { query: () => ({ findById: async id => groups[id] }) }
    WIKI.models.apiKeys = require('../../models/apiKeys')
    createApiKey = require('../../graph/resolvers/authentication').AuthenticationMutation.createApiKey
  })

  beforeEach(() => {
    insert = jest.fn(async () => ({ id: 10 }))
    WIKI.models.apiKeys.query = () => ({
      insert,
      findById: () => ({ patch: async () => 1 })
    })
  })

  afterAll(() => {
    delete global.WIKI
  })

  const create = (permissions, args) => createApiKey({}, { name: 'test', expiration: '30d', ...args }, { req: { user: { permissions } } })

  const expectDenied = res => {
    expect(res.responseResult.succeeded).toBe(false)
    expect(res.key).toBeUndefined()
    expect(insert).not.toHaveBeenCalled()
  }
  const expectGroup = (res, grp) => {
    expect(res.responseResult.succeeded).toBe(true)
    expect(jwt.decode(res.key).grp).toBe(grp)
  }

  it.each([
    ['full access', { fullAccess: true, group: 3 }],
    ['the Administrators group', { fullAccess: false, group: 1 }],
    ['another group with manage:system', { fullAccess: false, group: 4 }],
    ['an administrative group', { fullAccess: false, group: 5 }],
    ['a group that does not exist', { fullAccess: false, group: 99 }],
    ['no group', { fullAccess: false }]
  ])('denies manage:api a key for %s', async (label, args) => {
    expectDenied(await create(['manage:api', 'read:pages'], args))
  })

  it('allows manage:api a key for a content group', async () => {
    expectGroup(await create(['manage:api'], { fullAccess: false, group: 3 }), 3)
  })

  it('allows manage:api + manage:groups a key for an administrative group, but not manage:system', async () => {
    const permissions = ['manage:api', 'manage:groups']
    expectGroup(await create(permissions, { fullAccess: false, group: 5 }), 5)
    insert.mockClear()
    expectDenied(await create(permissions, { fullAccess: false, group: 4 }))
    expectDenied(await create(permissions, { fullAccess: true }))
  })

  it('allows manage:system any existing scope', async () => {
    expectGroup(await create(['manage:system'], { fullAccess: true }), 1)
    expectGroup(await create(['manage:system'], { fullAccess: false, group: 1 }), 1)
    expectGroup(await create(['manage:system'], { fullAccess: false, group: 4 }), 4)
  })
})
