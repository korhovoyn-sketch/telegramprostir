/**
 * Сторінковий бік установки клавіатури — спільний для tests/ios і tests/android. Мок-сервер вставляє цей файл
 * першим у <head>, тож він працює до коду застосунку.
 *
 *   ?kbnav=БЦ Рубін|Офіс 102|@Редагувати обʼєкт   дійти до екрана самому: видимий текст або @aria-label.
 *                                                 Справжні тапи лишаються для полів і клавіатури.
 *   ?kbopts=lite                                  без блюру й анімацій: на раннері без GPU сторінка інакше
 *                                                 відповідає за 300 мс замість 20 і ховає дефекти порядку подій
 *   ?kbopts=busy                                  сторінка зайнята 0.7 с одразу після звіту про клавіатуру — як на
 *                                                 повільному телефоні: Telegram встигає прокрутити вебвʼю сам
 *   ?kbopts=zoomable                              масштаб двома пальцями НЕ заборонено, хоч застосунок і просить: чи
 *                                                 тримається висота в клієнта, який на заборону не зважає
 *
 * Пише: `ev` — стрічка подій (фокус, вікно, visualViewport, звіт Telegram, наші змінні) і знімок стану кадру.
 */
(function () {
  if (document.currentScript) document.currentScript.remove() // зайвий вузол у <head> ламав би гідратацію React
  var q = new URLSearchParams(location.search)
  var plan = (q.get('kbnav') || '').split('|').filter(Boolean)
  var opts = (q.get('kbopts') || '').split(',')
  try {
    localStorage.setItem('ob_v1', JSON.stringify(['owner-fab', 'obj-fab', 'realtor-qr', 'col-fab']))
    localStorage.setItem('ps_lang', 'uk')
  } catch (e) { /* без сховища підказки просто покажуться */ }

  // ── стрічка подій ──────────────────────────────────────────────────────────────────────────
  var ev = []
  var now = function () { return Math.round(performance.timeOrigin + performance.now()) }
  var push = function (n, d) { ev.push([now(), n, d == null ? '' : d]) }
  var label = function (e) { return e && e.getAttribute ? (e.getAttribute('aria-label') || e.tagName) : '' }
  addEventListener('focusin', function (e) { push('focusin', label(e.target)) }, true)
  addEventListener('focusout', function (e) { push('focusout', label(e.target)) }, true)
  addEventListener('keydown', function (e) { if (e.key === 'Enter') push('Enter', e.isComposing ? 'слово ще складається' : '') }, true)
  addEventListener('error', function (e) { push('JSERROR', (e.message || '') + ' @' + (e.filename || '') + ':' + e.lineno) }, true)
  addEventListener('unhandledrejection', function (e) { push('JSREJECT', String(e.reason)) })
  addEventListener('resize', function () { push('win.resize', innerHeight) }, true)
  document.addEventListener('scroll', function (e) {
    if (e.target === document) push('doc.scroll', scrollY)
    else if (e.target.id === 'app-root') push('ROOT.scroll', e.target.scrollTop)
  }, true)
  document.addEventListener('visibilitychange', function () { push('видимість', document.visibilityState) })
  var vv = window.visualViewport
  if (vv) {
    vv.addEventListener('resize', function () { push('vv.resize', vv.height) })
    vv.addEventListener('scroll', function () { push('vv.scroll', vv.offsetTop + '/' + vv.pageTop) })
  }

  document.addEventListener('DOMContentLoaded', function () {
    var de = document.documentElement, last = ''
    new MutationObserver(function () {
      var cur = 'kbh=' + de.style.getPropertyValue('--keyboard-h') + ' tgvh=' + de.style.getPropertyValue('--tg-vh') + ' cls=' + de.className
      if (cur !== last) { last = cur; push('css', cur) }
    }).observe(de, { attributes: true, attributeFilter: ['style', 'class'] })
    // Звіт Telegram: iOS кличе TelegramGameProxy, Android — Telegram.WebView.
    setInterval(function () {
      [window.TelegramGameProxy, window.Telegram && window.Telegram.WebView].forEach(function (p) {
        if (!p || p.__kb || !p.receiveEvent) return
        var o = p.receiveEvent
        p.__kb = 1
        p.receiveEvent = function (n, d) {
          if (n !== 'viewport_changed') return o.apply(this, arguments)
          push('tg.viewport', d && d.height)
          var res = o.apply(this, arguments)
          if (opts.indexOf('busy') >= 0 && d && d.height < innerHeight - 120) {
            var end = performance.now() + 700
            while (performance.now() < end) { /* головний потік зайнятий */ }
            push('busy', 700)
          }
          return res
        }
      })
    }, 100)
    if (opts.indexOf('lite') >= 0) {
      var s = document.createElement('style')
      s.textContent = '*,*::before,*::after{backdrop-filter:none!important;-webkit-backdrop-filter:none!important;animation:none!important}'
      document.head.appendChild(s)
    }
    setTimeout(walk, 300)
  })

  // ── шлях до екрана ─────────────────────────────────────────────────────────────────────────
  var visible = function (e) { var r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0 }
  function find(step) {
    if (step[0] === '@') {
      return Array.prototype.filter.call(document.querySelectorAll('[aria-label]'), function (e) { return e.getAttribute('aria-label') === step.slice(1) && visible(e) })[0]
    }
    var w = document.createTreeWalker(document.getElementById('app-root') || document.body, NodeFilter.SHOW_TEXT), n
    while ((n = w.nextNode())) if (n.nodeValue.trim() === step && visible(n.parentElement)) return n.parentElement
    return null
  }
  /** Екран уже намальовано, тобто React узяв сторінку: доти він повернув би змінений тег на місце. */
  function drawn() {
    if (opts.indexOf('zoomable') >= 0) document.querySelectorAll('meta[name=viewport]').forEach(function (m) { m.content = 'width=device-width, initial-scale=1' })
    var d = document.createElement('div')
    d.style.cssText = 'position:fixed;visibility:hidden;padding:env(safe-area-inset-top) env(safe-area-inset-right) env(safe-area-inset-bottom) env(safe-area-inset-left);margin-bottom:var(--safe-bottom)'
    document.body.appendChild(d)
    var c = getComputedStyle(d)
    push('врізи', 'env ' + c.padding + ' · --safe-bottom ' + c.marginBottom + ' · тегів viewport ' + document.querySelectorAll('meta[name=viewport]').length)
    d.remove()
  }
  var at = 0
  function walk() {
    if (at >= plan.length) return
    var e = find(plan[at])
    if (e && !at) drawn()
    if (e) { at++; e.click(); setTimeout(walk, 700) } else setTimeout(walk, 150)
  }

  // ── знімок стану ───────────────────────────────────────────────────────────────────────────
  var r1 = function (v) { return Math.round(v * 10) / 10 }
  window.__kbSample = function () {
    var a = document.activeElement
    if (a === document.body) a = null
    var r = a ? a.getBoundingClientRect() : null
    var root = document.getElementById('app-root'), rr = root ? root.getBoundingClientRect() : null
    var b = (a && a.closest && a.closest('.body')) || document.querySelector('.body')
    var cs = getComputedStyle(document.documentElement)
    return JSON.stringify({
      ih: innerHeight, dsh: document.documentElement.scrollHeight, sy: scrollY,
      vv: vv ? [r1(vv.height), vv.offsetTop, vv.pageTop, vv.scale] : null,
      kbh: cs.getPropertyValue('--keyboard-h').trim(), tgvh: cs.getPropertyValue('--tg-vh').trim(),
      cls: document.documentElement.className,
      root: rr ? [r1(rr.top), r1(rr.height)] : null, rst: root ? root.scrollTop : null,
      act: r ? [label(a), r1(r.top), r1(r.height)] : null,
      body: b ? [Math.round(b.scrollTop), b.scrollHeight, b.clientHeight] : null,
      ev: ev.splice(0),
    })
  }

  // Android: хост не опитує сторінку — вона пише сама, щокадру, і додає мапу полів для водія (drive.py).
  var bridge = window.TelegramWebviewProxy
  if (!bridge || !bridge.trace) return
  var lastSample = '', lastFields = '', tick = 0
  var line = function (kind, s) { bridge.trace(now() + '.0 ' + kind + ' ' + s + '\n') }
  ;(function frame() {
    var s = window.__kbSample()
    if (s !== lastSample) { lastSample = s; line('J', s) }
    if (tick++ % 12 === 0) {
      var f = JSON.stringify(Array.prototype.map.call(document.querySelectorAll('input,textarea,button'), function (e) {
        var c = e.getBoundingClientRect()
        return [label(e) === e.tagName ? (e.textContent || '').trim() : label(e), Math.round(c.left), Math.round(c.top), Math.round(c.width), Math.round(c.height)]
      }).filter(function (e) { return e[0] && e[3] > 0 && e[4] > 0 }))
      if (f !== lastFields) { lastFields = f; line('F', f) }
    }
    requestAnimationFrame(frame)
  })()
})()
