const crypto = require('crypto')
const jwt = require('jsonwebtoken')
const passport = require('passport')

/* global WIKI */

const passphrase = 'test'
const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'pkcs1', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs1', format: 'pem', cipher: 'aes-256-cbc', passphrase }
})

const profileArgs = { name: 'Changed', jobTitle: '', location: '', timezone: 'UTC', dateFormat: '', appearance: '' }
const passwordArgs = { current: 'old-password', new: 'new-password' }

describe('graph/resolvers/user (current user operations)', () => {
  let resolvers

  beforeAll(async () => {
    class AuthRequired extends Error {}
    global.WIKI = {
      Error: { AuthRequired },
      config: {
        api: { isEnabled: true },
        auth: { audience: 'urn:wiki.js' },
        certs: { private: privateKey, public: publicKey },
        sessionSecret: passphrase
      },
      logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn() },
      models: { authentication: { getStrategies: async () => [] } }
    }
    jest.doMock('../../core/cache', () => ({ init: () => ({}) }))
    WIKI.auth = require('../../core/auth')
    WIKI.auth.passport = passport
    WIKI.auth.validApiKeys = [7]
    WIKI.auth.groups = {
      1: { id: 1, permissions: ['manage:system'] },
      3: { id: 3, permissions: ['read:pages'] }
    }
    await WIKI.auth.activateStrategies()
    resolvers = require('../../graph/resolvers/user')
  })

  beforeEach(() => {
    WIKI.models.users = {
      query: jest.fn(() => ({
        findById: async id => ({ id, isActive: true, isVerified: true, providerKey: 'local', verifyPassword: async () => true })
      })),
      updateUser: jest.fn(),
      refreshToken: jest.fn(async () => ({ token: 'new-token' }))
    }
  })

  afterAll(() => {
    delete global.WIKI
  })

  // Run an actual API key through the authentication middleware
  const authenticateKey = async grp => {
    const key = jwt.sign({ api: 7, grp }, { key: privateKey, passphrase }, {
      algorithm: 'RS256',
      expiresIn: '1h',
      audience: 'urn:wiki.js',
      issuer: 'urn:wiki.js'
    })
    const req = { headers: { authorization: `Bearer ${key}` }, get: () => null }
    await new Promise((resolve, reject) => {
      WIKI.auth.authenticate(req, {}, err => err ? reject(err) : resolve())
    })
    return { req }
  }

  const expectUntouched = () => {
    expect(WIKI.models.users.query).not.toHaveBeenCalled()
    expect(WIKI.models.users.updateUser).not.toHaveBeenCalled()
    expect(WIKI.models.users.refreshToken).not.toHaveBeenCalled()
  }

  describe.each([['limited', 3], ['full access', 1]])('using a %s API key', (label, grp) => {
    it.each([['updateProfile', profileArgs], ['changePassword', passwordArgs]])('denies %s without issuing a token', async (name, args) => {
      const context = await authenticateKey(grp)
      expect(context.req.user.permissions).toEqual(WIKI.auth.groups[grp].permissions)
      const res = await resolvers.UserMutation[name]({}, args, context)
      expect(res.responseResult.succeeded).toBe(false)
      expect(res.responseResult.message).toMatch(/API key/)
      expect(res.jwt).toBeUndefined()
      expectUntouched()
    })

    it('denies the profile query', async () => {
      await expect(resolvers.UserQuery.profile({}, {}, await authenticateKey(grp))).rejects.toThrow(/API key/)
      expectUntouched()
    })
  })

  // Root administrator included, as it shares its ID with API keys
  it.each([1, 5])('allows actual user %i', async id => {
    const context = { req: { user: { id, permissions: ['read:pages'] } } }
    expect((await resolvers.UserQuery.profile({}, {}, context)).id).toBe(id)
    expect((await resolvers.UserMutation.updateProfile({}, profileArgs, context)).jwt).toBe('new-token')
    expect((await resolvers.UserMutation.changePassword({}, passwordArgs, context)).jwt).toBe('new-token')
    expect(WIKI.models.users.updateUser).toHaveBeenCalledWith(expect.objectContaining({ id }))
  })

  it('denies guests', async () => {
    const context = { req: { user: { id: 2, permissions: [] } } }
    await expect(resolvers.UserQuery.profile({}, {}, context)).rejects.toThrow(WIKI.Error.AuthRequired)
    expect((await resolvers.UserMutation.updateProfile({}, profileArgs, context)).responseResult.succeeded).toBe(false)
    expectUntouched()
  })
})
