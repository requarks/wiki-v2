/* global WIKI */

const crypto = require('crypto')
const jwt = require('jsonwebtoken')
const Knex = require('knex')
const tfa = require('node-2fa')
const { Model } = require('objection')

/**
 * Deactivated accounts must not be able to obtain a session, no matter which login path is used.
 * Uses the actual models on an in-memory database.
 */
describe('models/users - deactivated accounts', () => {
  const userId = 3
  const secret = tfa.generateSecret({ name: 'Wiki', account: 'jane@example.com' }).secret
  const context = {
    req: {
      login: (usr, opts, cb) => cb(),
      logIn: (usr, opts, cb) => cb()
    }
  }
  let knex, users, userKeys

  const securityCode = () => tfa.generateToken(secret).token
  const setActive = isActive => knex('users').where('id', userId).update({ isActive })
  const expectValidJwt = token => {
    const payload = jwt.verify(token, WIKI.config.certs.public)
    expect(payload.id).toBe(userId)
    expect(payload.permissions).toEqual(['write:pages'])
  }

  // Each path returns the issued JWT
  const paths = {
    'refresh by ID': async () => (await users.refreshToken(userId)).token,
    'verification link': async () => {
      const token = await userKeys.generateToken({ userId, kind: 'verify' })
      const usr = await userKeys.validateToken({ kind: 'verify', token })
      return (await users.refreshToken(usr)).token
    },
    '2FA login': async () => {
      const continuationToken = await userKeys.generateToken({ userId, kind: 'tfa' })
      return (await users.loginTFA({ securityCode: securityCode(), continuationToken }, context)).jwt
    },
    '2FA setup': async () => {
      const continuationToken = await userKeys.generateToken({ userId, kind: 'tfaSetup' })
      return (await users.loginTFA({ securityCode: securityCode(), continuationToken, setup: true }, context)).jwt
    },
    'mandatory password change': async () => {
      const continuationToken = await userKeys.generateToken({ userId, kind: 'changePwd' })
      return (await users.loginChangePassword({ newPassword: 'new-password', continuationToken }, context)).jwt
    }
  }

  beforeAll(async () => {
    knex = Knex({
      client: 'sqlite3',
      connection: { filename: ':memory:' },
      useNullAsDefault: true,
      pool: { min: 1, max: 1 }
    })
    Model.knex(knex)

    const certs = crypto.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'pkcs1', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs1', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'secret' }
    })
    global.WIKI = {
      Error: require('../../helpers/error'),
      auth: { strategies: {} },
      config: {
        title: 'Wiki',
        host: 'https://wiki.example.com',
        sessionSecret: 'secret',
        certs: { private: certs.privateKey, public: certs.publicKey },
        auth: { audience: 'urn:wiki.js', tokenExpiration: '30m', enforce2FA: false }
      },
      data: { authentication: [] },
      logger: { debug: jest.fn(), info: jest.fn(), warn: jest.fn() },
      models: { knex }
    }

    await knex.schema.createTable('users', table => {
      table.increments('id')
      table.string('email')
      table.string('name')
      table.string('password')
      table.boolean('tfaIsActive')
      table.string('tfaSecret')
      table.boolean('isActive')
      table.boolean('isVerified')
      table.boolean('mustChangePwd')
      table.string('lastLoginAt')
      table.string('updatedAt')
    })
    await knex.schema.createTable('groups', table => {
      table.increments('id')
      table.string('name')
      table.json('permissions')
      table.string('redirectOnLogin')
    })
    await knex.schema.createTable('userGroups', table => {
      table.integer('userId')
      table.integer('groupId')
    })
    await knex.schema.createTable('userKeys', table => {
      table.increments('id')
      table.string('kind')
      table.string('token')
      table.string('createdAt')
      table.string('validUntil')
      table.integer('userId')
    })

    users = WIKI.models.users = require('../../models/users')
    userKeys = WIKI.models.userKeys = require('../../models/userKeys')
    WIKI.models.groups = require('../../models/groups')

    await knex('groups').insert({ id: 5, name: 'Editors', permissions: '["write:pages"]', redirectOnLogin: '/' })
    await knex('users').insert({
      id: userId,
      email: 'jane@example.com',
      name: 'Jane',
      tfaIsActive: true,
      tfaSecret: secret,
      isActive: true,
      isVerified: true,
      mustChangePwd: false
    })
    await knex('userGroups').insert({ userId, groupId: 5 })
  })

  afterAll(async () => {
    await knex.destroy()
    delete global.WIKI
  })

  describe.each(Object.keys(paths))('%s', name => {
    it('issues a token for an active account', async () => {
      await setActive(true)
      expectValidJwt(await paths[name]())
    })

    it('rejects a deactivated account', async () => {
      await setActive(false)
      await expect(paths[name]()).rejects.toThrow(WIKI.Error.AuthAccountBanned)
    })
  })

  describe('2FA setup token', () => {
    beforeEach(() => setActive(true))

    it('cannot be reused once setup is complete', async () => {
      const continuationToken = await userKeys.generateToken({ userId, kind: 'tfaSetup' })
      const login = () => users.loginTFA({ securityCode: securityCode(), continuationToken, setup: true }, context)

      expectValidJwt((await login()).jwt)
      await expect(login()).rejects.toThrow(WIKI.Error.AuthValidationTokenInvalid)
    })

    it('can be retried after an incorrect code', async () => {
      const continuationToken = await userKeys.generateToken({ userId, kind: 'tfaSetup' })
      // Codes are numeric, so this can never match
      await expect(users.loginTFA({ securityCode: 'abcdef', continuationToken, setup: true }, context))
        .rejects.toThrow(WIKI.Error.AuthTFAFailed)

      expectValidJwt((await users.loginTFA({ securityCode: securityCode(), continuationToken, setup: true }, context)).jwt)
    })
  })
})
