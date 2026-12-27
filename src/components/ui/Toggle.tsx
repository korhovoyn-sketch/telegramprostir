'use client'
import { hapticImpact } from '@/lib/telegram'

interface ToggleProps {
  value: boolean
  onChange: (v: boolean) => void
  /** Назва для читалки — підпис рядка поруч програмно НЕ звʼязаний. */
  label: string
}

/**
 * `<button role="switch">`, а не `<div>`: дів не отримував фокуса й не
 * реагував на клавіатуру, тож з компʼютера перемикач було не перемкнути, а
 * читалка казала «перемикач» без назви (зонд форми, аудит станів 12/2026).
 */
export default function Toggle({ value, onChange, label }: ToggleProps) {
  return (
    <button
      type="button"
      className={`tgl ${value ? 'on' : ''}`}
      onClick={() => { hapticImpact('medium'); onChange(!value) }}
      role="switch"
      aria-checked={value}
      aria-label={label}
    >
      <span className="tgl-tr"><span className="tgl-th" /></span>
    </button>
  )
}
