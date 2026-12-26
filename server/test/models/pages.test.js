const { getPageRuleArgs } = require('../../helpers/page')

/* global WIKI */

const user = { id: 5, permissions: ['read:pages', 'write:pages', 'delete:pages', 'read:comments'], groups: [5] }
const admin = { id: 1, permissions: ['manage:system'], groups: [1] }
const roles = user.permissions

describe('page rules on databases that ignore case and accents', () => {
  let pages
  let treeRows

  beforeAll(() => {
    global.WIKI = {
      Error: require('../../helpers/error'),
      cache: {},
      config: {},
      events: { outbound: { emit: jest.fn() } },
      logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn() },
      models: {}
    }
    jest.doMock('../../core/cache', () => ({ init: () => ({}) }))
    WIKI.auth = require('../../core/auth')
    pages = require('../../models/pages')
  })

  beforeEach(() => {
    treeRows = []
    const query = { select: () => query, where: () => query, whereIn: async () => treeRows }
    WIKI.models = { pages, knex: () => query }
    WIKI.auth.groups = {
      5: {
        pageRules: [
          { deny: false, match: 'START', path: '', locales: [], roles },
          { deny: true, match: 'START', path: 'secret', locales: ['en'], roles }
        ]
      }
    }
  })

  afterAll(() => {
    delete global.WIKI
  })

  describe('getPageRuleArgs', () => {
    const page = { path: 'secret/page', localeCode: 'en', tags: [{ tag: 'a' }] }

    it.each([
      ['en', 'secret/page'],
      ['en', 'Secret/page'],
      ['en', 'sécret/page'],
      ['EN', 'secret/page']
    ])('denies access to the loaded page when requested as %s/%s', (locale, path) => {
      const args = getPageRuleArgs({ locale, path, explicitLocale: true }, page)
      expect(args).toEqual({ locale: 'en', path: 'secret/page', explicitLocale: true, tags: page.tags })
      expect(WIKI.auth.checkAccess(user, ['read:pages'], args)).toBe(false)
    })

    it.each([undefined, null, false])('uses the requested path when no page was loaded (%s)', noPage => {
      expect(getPageRuleArgs({ locale: 'en', path: 'new' }, noPage)).toEqual({ locale: 'en', path: 'new', tags: [] })
    })
  })

  describe('comments list', () => {
    it('checks access against the loaded page', async () => {
      const list = require('../../graph/resolvers/comment').CommentQuery.list
      const query = {
        select: () => query,
        findOne: () => query,
        withGraphJoined: () => query,
        modifyGraph: async () => ({ id: 1, path: 'secret/page', localeCode: 'en', tags: [] })
      }
      WIKI.models.pages = { query: () => query }
      await expect(list(null, { locale: 'en', path: 'Secret/page' }, { req: { user } })).rejects.toThrow('not authorized')
    })
  })

  describe('checkPathSpelling', () => {
    const check = (destinationPath, destinationLocale = 'en', usr = user) => pages.checkPathSpelling({ user: usr, destinationLocale, destinationPath })
    const conflict = 'spelled differently'

    beforeEach(() => {
      treeRows = [{ path: 'secret', localeCode: 'en', depth: 1 }]
    })

    it('rejects a parent folder that is spelled differently', async () => {
      await expect(check('Secret/new')).rejects.toThrow(conflict)
      await expect(check('sécret/sub/new')).rejects.toThrow(conflict)
    })

    it('rejects a page that is spelled differently than an existing folder', async () => {
      await expect(check('Secret')).rejects.toThrow(conflict)
    })

    it('rejects a locale that is spelled differently', async () => {
      await expect(check('secret/new', 'EN')).rejects.toThrow(conflict)
    })

    it('accepts the existing spelling', async () => {
      await expect(check('secret/new')).resolves.toBeUndefined()
    })

    it('accepts a new folder', async () => {
      treeRows = []
      await expect(check('other/new')).resolves.toBeUndefined()
    })

    it('accepts either spelling when both already exist', async () => {
      treeRows.push({ path: 'Secret', localeCode: 'en', depth: 1 })
      await expect(check('Secret/new')).resolves.toBeUndefined()
      await expect(check('secret/new')).resolves.toBeUndefined()
    })

    it('does not restrict system admins', async () => {
      await expect(check('Secret/new', 'en', admin)).resolves.toBeUndefined()
    })
  })

  describe('deletePage', () => {
    it('applies page rules limited to a locale', async () => {
      WIKI.models.pages = { getPageFromDb: async () => ({ id: 1, path: 'secret/page', localeCode: 'en' }) }
      await expect(pages.deletePage({ id: 1, user })).rejects.toThrow('not authorized')
    })
  })
})
