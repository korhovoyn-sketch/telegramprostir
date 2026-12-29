'use client'

import { useAppSlice } from '@/store/appStore'
import ProxMascot from '@/components/ProxMascot'
import { GlassDbIcon, GlassPhoto, GlassShare } from '@/components/Icons'
import { tr } from '@/lib/i18n'

export default function EmptyStateScreen() {
  const { navigate } = useAppSlice('navigate')
  // Екран лише ВЛАСНИКА: сюди веде тільки ProfileSetup для ролі owner (рієлтор
  // іде на свій дашборд). Гілка рієлтора з «Сканувати QR» була недосяжна й
  // прибрана — її не бачив жоден тест і жоден користувач.
  return (
    <div className="scr bg-empty">
      {/* Scrollable content; the create button stays pinned at the bottom (position:absolute) */}
      <div className="body" style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', paddingBottom: 'calc(var(--btn-h) + 40px + var(--safe-bottom))' }}>
        <div className="sticker-wrap">
          <div className="sticker">
            <ProxMascot mood="happy" size={130} />
          </div>
        </div>

        <div className="heading">{tr('Немає жодної бази')}</div>
        <div className="subtext">
          {tr('Створи першу базу обʼєктів нерухомості — це займе менше хвилини')}
        </div>

        {/* Tips */}
        {/* maxWidth, а не лише width: інлайновий 100% перебивав колонку читання — на
            десктопі підказки тяглись на всю рамку (1100px), заміряно desktop-layout. */}
        <div className="features-list" style={{ width: '100%', maxWidth: 'var(--measure)' }}>
          <div className="feature">
            <GlassDbIcon type="business_center" color="blue" size={32} />
            <div>
              <div className="feature-t">{tr('1. Назви базу')}</div>
              <div className="feature-s">{tr('Наприклад «БЦ Олімп» або «ЖК Перемоги»')}</div>
            </div>
          </div>
          <div className="feature">
            <GlassPhoto size={32} />
            <div>
              <div className="feature-t">{tr('2. Додай обʼєкти')}</div>
              <div className="feature-s">{tr('Офіси, квартири, магазини з фото і ціною')}</div>
            </div>
          </div>
          <div className="feature">
            <GlassShare size={32} />
            <div>
              <div className="feature-t">{tr('3. Поділись QR')}</div>
              <div className="feature-s">{tr('Рієлтори отримають доступ миттєво')}</div>
            </div>
          </div>
        </div>
      </div>

      <button
        className="mbtn success"
        onClick={() => navigate('create-db')}
      >
        {tr('Створити першу базу')}
      </button>
    </div>
  )
}
