const path = require('path')
const _ = require('lodash')

/* global WIKI */

const scripting = ['write:scripts', 'write:styles']
const admin = { id: 1, permissions: ['manage:system'], groups: [1] }
const author = { id: 5, permissions: ['read:pages', 'write:pages', 'manage:pages', ...scripting], groups: [5] }

const allow = (rulePath, roles, opts = {}) => ({ deny: false, match: 'START', path: rulePath, locales: [], roles, ...opts })
const denyTag = (tag, roles) => ({ deny: true, match: 'TAG', path: tag, locales: [], roles })

const SERVERPATH = path.join(__dirname, '../..')

describe('updatePage access checks', () => {
  let pages
  let knex

  beforeAll(async () => {
    const noop = () => {}
    global.WIKI = {
      ROOTPATH: path.join(SERVERPATH, '..'),
      SERVERPATH,
      IS_DEBUG: false,
      IS_MASTER: true,
      Error: require('../../helpers/error'),
      cache: { get: noop, set: noop, del: noop },
      config: {
        db: { type: 'sqlite', storage: ':memory:', host: '', port: 0, user: '', pass: '', db: '' },
        lang: { code: 'en' },
        pool: { min: 1, max: 1 }
      },
      data: {
        editors: [{ key: 'markdown', contentType: 'markdown' }],
        searchEngine: { created: noop, updated: noop, renamed: noop }
      },
      events: { outbound: { emit: noop } },
      logger: { info: noop, debug: noop, warn: noop, error: noop }
    }
    WIKI.models = require('../../core/db').init()
    WIKI.auth = require('../../core/auth')
    await WIKI.models.onReady

    pages = WIKI.models.pages
    knex = WIKI.models.knex

    // -> Side effects that are irrelevant to access checks
    for (const method of ['renderPage', 'rebuildTree', 'reconnectLinks', 'deletePageFromCache']) {
      jest.spyOn(pages, method).mockResolvedValue()
    }
    jest.spyOn(WIKI.models.storage, 'pageEvent').mockResolvedValue()

    const dates = { createdAt: '2026-01-01', updatedAt: '2026-01-01' }
    await knex('locales').insert({ code: 'en', name: 'English', nativeName: 'English', isRTL: false, strings: '{}', availability: 100, ...dates })
    await knex('authentication').insert({ key: 'local', isEnabled: true, selfRegistration: false, config: '{}', domainWhitelist: '{}', autoEnrollGroups: '{}', strategyKey: 'local', displayName: 'Local', order: 0 })
    for (const { id } of [admin, author]) {
      await knex('users').insert({ id, email: `user${id}@example.com`, name: `User ${id}`, providerKey: 'local', localeCode: 'en', defaultEditor: 'markdown', ...dates })
    }
  })

  afterEach(async () => {
    await knex('pageTags').del()
    await knex('pageHistory').del()
    await knex('pages').del()
  })

  afterAll(async () => {
    await knex.destroy()
    jest.restoreAllMocks()
    delete global.WIKI
  })

  const setRules = (...pageRules) => {
    WIKI.auth.groups = { 5: { pageRules } }
  }

  const create = (pagePath, opts = {}) => pages.createPage({
    path: pagePath,
    locale: 'en',
    title: 'Title',
    description: '',
    content: 'original',
    editor: 'markdown',
    isPrivate: false,
    isPublished: true,
    tags: [],
    user: admin,
    ...opts
  })

  const update = (page, opts = {}) => pages.updatePage({
    id: page.id,
    title: 'Title',
    description: '',
    content: 'edited',
    isPublished: true,
    scriptJs: 'injected',
    scriptCss: 'a{color:red}',
    tags: [],
    user: author,
    ...opts
  })

  const stored = async page => {
    const row = await pages.query().findById(page.id).withGraphFetched('tags')
    const history = await knex('pageHistory').where('pageId', page.id)
    return { path: row.path, content: row.content, js: row.extra.js, css: row.extra.css, tags: _.map(row.tags, 'tag'), history: history.length }
  }

  const expectUntouched = async (page, opts = {}) => {
    expect(await stored(page)).toEqual({ path: page.path, content: 'original', js: '', css: '', tags: [], history: 0, ...opts })
  }

  describe('scripts and styles', () => {
    beforeEach(() => setRules(allow('target', ['write:pages']), allow('mine', ['write:pages', ...scripting])))

    it.each([
      ['its own path', { path: 'target/page', locale: 'en' }],
      ['no path', {}]
    ])('are not saved without permission when naming %s', async (name, destination) => {
      const page = await create('target/page')
      await update(page, destination)
      expect(await stored(page)).toMatchObject({ content: 'edited', js: '', css: '' })
    })

    it('are not saved by naming a path where they are allowed', async () => {
      const page = await create('target/page')
      await expect(update(page, { path: 'mine/page', locale: 'en' })).rejects.toThrow('not authorized to move')
      await expectUntouched(page)
    })

    it('are not saved by naming a locale where they are allowed', async () => {
      setRules(allow('target', ['write:pages']), allow('target', scripting, { locales: ['fr'] }))
      const page = await create('target/page')
      await expect(update(page, { path: 'target/page', locale: 'fr' })).rejects.toThrow('not authorized to move')
      await expectUntouched(page)
    })

    it('are kept when the user is not allowed to change them', async () => {
      const page = await create('target/page', { scriptJs: 'admin', scriptCss: 'b{color:red}' })
      await update(page)
      expect(await stored(page)).toMatchObject({ content: 'edited', js: 'admin', css: 'b{color:red}' })
    })

    it('are saved when allowed', async () => {
      const page = await create('mine/page')
      await update(page)
      expect(await stored(page)).toMatchObject({ content: 'edited', js: 'injected', css: 'a{color:red}' })
    })
  })

  describe('tag rules', () => {
    it('deny scripts and styles on a tagged page, even when removing the tag', async () => {
      setRules(allow('', ['write:pages', ...scripting]), denyTag('locked', scripting))
      const page = await create('page', { tags: ['locked'] })
      await update(page, { tags: [] })
      expect(await stored(page)).toMatchObject({ content: 'edited', js: '', css: '' })
    })

    it('deny updating a tagged page', async () => {
      setRules(allow('', ['write:pages', ...scripting]), denyTag('locked', ['write:pages']))
      const page = await create('page', { tags: ['locked'] })
      await expect(update(page)).rejects.toThrow('not authorized to update')
      await expectUntouched(page, { tags: ['locked'] })
    })

    it('deny moving a tagged page', async () => {
      setRules(allow('', ['write:pages', 'manage:pages']), denyTag('locked', ['manage:pages']))
      const page = await create('page', { tags: ['locked'] })
      await expect(update(page, { path: 'moved', tags: [] })).rejects.toThrow('not authorized to move')
      await expect(pages.movePage({ id: page.id, destinationPath: 'moved', destinationLocale: 'en', user: author })).rejects.toThrow('not authorized to move')
      await expectUntouched(page, { tags: ['locked'] })
    })

    it('do not leave a partial update when a new tag denies the move', async () => {
      setRules(allow('', ['write:pages', 'manage:pages']), denyTag('locked', ['manage:pages']))
      const page = await create('page')
      await expect(update(page, { path: 'moved', tags: [' Locked '] })).rejects.toThrow('not authorized to move')
      await expectUntouched(page)
    })
  })

  describe('moves', () => {
    beforeEach(() => setRules(allow('target', ['write:pages', 'manage:pages']), allow('mine', ['write:pages', 'manage:pages', ...scripting])))

    it('save the changes and move the page when allowed', async () => {
      const page = await create('mine/page')
      await update(page, { path: '/mine/moved/', locale: 'en' })
      expect(await stored(page)).toMatchObject({ path: 'mine/moved', content: 'edited', js: 'injected' })
    })

    it('cannot carry scripts to a path where they are not allowed', async () => {
      const page = await create('mine/page')
      await expect(update(page, { path: 'target/page' })).rejects.toThrow('not authorized to move')
      await expectUntouched(page)
    })

    it('save nothing when the destination already exists', async () => {
      await create('mine/taken')
      const page = await create('mine/page')
      await expect(update(page, { path: 'mine/taken' })).rejects.toThrow('already exists')
      await expectUntouched(page)
    })
  })
})
