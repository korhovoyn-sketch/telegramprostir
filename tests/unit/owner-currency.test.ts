import { describe, it, expect } from 'vitest'
import { readFileSync, readdirSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'

/**
 * ГРОШІ ЧУЖОЇ БАЗИ — У ВАЛЮТІ ЇЇ ВЛАСНИКА.
 *
 * Валюта глядача (`user.currency`) на суми чужої бази давала хибні гроші:
 * рієлтор бачив «₴2 160» замість «$2 160», гість — свої платежі в чужій
 * валюті, а редактор команди ВВОДИВ ставку під своїм символом у базу, що
 * рахує в іншій (080). Суму бази форматує `useOwnerCurrency` / `OwnerMoney`.
 *
 * Валюта глядача лишається законною лише там, де гроші — його власні. Кожен
 * такий файл — у списку з причиною; новий екран із `user.currency` падає тут.
 */
const ALLOWED: Record<string, string> = {
  'src/hooks/useOwnerCurrency.ts': 'сам хук: своя база → своя валюта',
  'src/screens/ProfileScreen.tsx': 'вибір власної валюти',
  'src/screens/NotificationsScreen.tsx': '«Найближчі платежі» беруть лише власні обʼєкти (owner_id = я)',
  'src/screens/DatabaseListScreen.tsx': 'зведений дохід — лише по базах, якими користувач володіє',
  'src/screens/RealtorDatabaseScreen.tsx': 'запасна, коли превʼю не віддало валюту власника',
}

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n)
    return statSync(p).isDirectory() ? files(p) : /\.tsx?$/.test(n) ? [p] : []
  })
}

describe('валюта сум', () => {
  const ROOT = process.cwd()
  // Звернення в КОДІ, а не в коментарях: коментар про старий баг — не баг.
  const uses = files(join(ROOT, 'src')).filter((f) => !f.includes('/types/')).filter((f) =>
    readFileSync(f, 'utf8').split('\n').some((l) => !/^\s*(\/\/|\*|\/\*)/.test(l) && /\buser\??\.currency\b|s\.user\?\.currency/.test(l)))
    .map((f) => relative(ROOT, f))

  it('валюта глядача — лише там, де гроші його власні', () => {
    expect(uses.filter((f) => !ALLOWED[f])).toEqual([])
  })

  it('список дозволених не протух (кожен файл справді її вживає)', () => {
    expect(Object.keys(ALLOWED).filter((f) => !uses.includes(f))).toEqual([])
  })
})
