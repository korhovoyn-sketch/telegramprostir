import { describe, it, expect } from 'vitest'
import { isAlreadyRegistered, isInvalidCredentials, isUniqueViolation } from '../../supabase/functions/_shared/authErrors'

/**
 * Гілка «запис не наш» у telegram-auth ВИДАЛЯЄ auth-запис. Тож вирішальне тут
 * не «що розпізнається», а «що НЕ розпізнається»: 429, 5xx і мережа мусять
 * лишатись поза нею, інакше завантажена хвилина GoTrue коштує користувачу
 * акаунта й сесій на всіх пристроях.
 */
describe('isInvalidCredentials', () => {
  it('новий GoTrue: code invalid_credentials', () => {
    expect(isInvalidCredentials({ status: 400, code: 'invalid_credentials', message: 'Invalid login credentials' })).toBe(true)
  })

  it('старий GoTrue без code: 400 + текст', () => {
    expect(isInvalidCredentials({ status: 400, message: 'Invalid login credentials' })).toBe(true)
  })

  it('429, 5xx, мережа, інший 400 — НЕ доказ самозванця', () => {
    expect(isInvalidCredentials({ status: 429, code: 'over_request_rate_limit', message: 'Request rate limit reached' })).toBe(false)
    expect(isInvalidCredentials({ status: 500, message: 'Internal Server Error' })).toBe(false)
    expect(isInvalidCredentials({ status: 503, message: 'Service Unavailable' })).toBe(false)
    expect(isInvalidCredentials({ status: 0, name: 'AuthRetryableFetchError', message: 'fetch failed' })).toBe(false)
    expect(isInvalidCredentials({ status: 400, code: 'email_not_confirmed', message: 'Email not confirmed' })).toBe(false)
    expect(isInvalidCredentials(null)).toBe(false)
  })
})

describe('isAlreadyRegistered', () => {
  it('розпізнає паралельно створений запис', () => {
    expect(isAlreadyRegistered({ status: 422, code: 'email_exists', message: 'A user with this email address has already been registered' })).toBe(true)
    expect(isAlreadyRegistered({ status: 422, message: 'User already registered' })).toBe(true)
  })

  it('інші збої створення — ні', () => {
    expect(isAlreadyRegistered({ status: 500, message: 'Database error creating new user' })).toBe(false)
    expect(isAlreadyRegistered(undefined)).toBe(false)
  })
})

describe('isUniqueViolation', () => {
  it('лише 23505', () => {
    expect(isUniqueViolation({ code: '23505' })).toBe(true)
    expect(isUniqueViolation({ code: '42P01' })).toBe(false)
    expect(isUniqueViolation(null)).toBe(false)
  })
})
