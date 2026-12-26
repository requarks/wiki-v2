/* global WIKI */

/**
 * Some databases (e.g. MySQL / MariaDB) ignore case and accents when comparing strings.
 * The query mocks below return look-alike rows, just like these databases do.
 */
describe('models/users', () => {
  let users

  beforeAll(() => {
    global.WIKI = {
      Error: require('../../helpers/error'),
      auth: { strategies: {} },
      config: { title: 'Wiki', host: 'https://wiki.example.com' },
      data: { authentication: [] },
      logger: { debug: jest.fn(), info: jest.fn(), warn: jest.fn() },
      models: {}
    }
    users = require('../../models/users')
  })

  afterAll(() => {
    delete global.WIKI
  })

  describe('loginForgotPassword', () => {
    it('sends the reset link to the address on file, not to a look-alike', async () => {
      const send = jest.fn()
      WIKI.mail = { send }
      WIKI.models = {
        userKeys: { generateToken: jest.fn().mockResolvedValue('token') },
        users: {
          query: () => ({
            where: () => ({
              first: async () => ({ id: 1, email: 'jane@example.com', isActive: true })
            })
          })
        }
      }

      await users.loginForgotPassword({ email: 'jane@exämple.com' }, {})

      expect(send).toHaveBeenCalledTimes(1)
      expect(send.mock.calls[0][0].to).toBe('jane@example.com')
    })
  })

  describe('processProfile', () => {
    let rows

    const login = (id, email) => users.processProfile({
      profile: { id, email, displayName: 'Test' },
      providerKey: 'sso'
    })

    const addRow = row => {
      const usr = { isActive: true, isSystem: false, ...row }
      usr.$query = () => ({
        patchAndFetch: async data => Object.assign(usr, data)
      })
      rows.push(usr)
      return usr
    }

    beforeEach(() => {
      rows = []
      WIKI.models = {
        users: {
          query: () => ({
            // Pending users have no provider ID yet
            where: async cond => rows.filter(r => cond.providerId === null ? !r.providerId : r.providerId)
          })
        }
      }
    })

    it('logs in the user with the same provider ID and updates the email', async () => {
      addRow({ id: 5, providerId: 'boss', email: 'boss@example.com' })
      const usr = await login('boss', 'boss@new.example.com')
      expect(usr.id).toBe(5)
      expect(usr.email).toBe('boss@new.example.com')
    })

    it('rejects a provider ID that only differs by accents', async () => {
      const boss = addRow({ id: 5, providerId: 'boss', email: 'boss@example.com' })
      await expect(login('böss', 'evil@example.org')).rejects.toThrow('not authorized')
      await expect(login('böss', 'boss@example.com')).rejects.toThrow('not authorized')
      expect(boss.email).toBe('boss@example.com')
    })

    it('rejects a provider ID that only differs by case when the email is different', async () => {
      const boss = addRow({ id: 5, providerId: 'boss', email: 'boss@example.com' })
      await expect(login('Boss', 'evil@example.org')).rejects.toThrow('not authorized')
      expect(boss.email).toBe('boss@example.com')
    })

    it('accepts a provider ID that only differs by case when the email is the same', async () => {
      addRow({ id: 5, providerId: 'boss', email: 'boss@example.com' })
      expect((await login('Boss', 'Boss@example.com')).id).toBe(5)
    })

    it('prefers the exact provider ID over a look-alike', async () => {
      addRow({ id: 5, providerId: 'boss', email: 'boss@example.com' })
      addRow({ id: 6, providerId: 'böss', email: 'other@example.com' })
      expect((await login('böss', 'other@example.com')).id).toBe(6)
    })

    it('links a pending user with the same email', async () => {
      const invited = addRow({ id: 7, providerId: null, email: 'new@example.com' })
      expect((await login('777', 'New@example.com')).id).toBe(7)
      expect(invited.providerId).toBe('777')
    })

    it('does not link a pending user to a look-alike email', async () => {
      const invited = addRow({ id: 7, providerId: null, email: 'new@example.com' })
      await expect(login('777', 'new@exämple.com')).rejects.toThrow('not authorized')
      expect(invited.providerId).toBeNull()
    })
  })
})
