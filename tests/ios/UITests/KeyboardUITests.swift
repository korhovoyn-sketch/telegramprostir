import XCTest

// Справжні тапи по справжніх полях. Перевірок тут немає навмисно: установка ЗНІМАЄ, що бачить
// людина (відео + покадровий журнал), а висновки робить tests/keyboard/analyze.py — на старому й новому
// коді однаково, тож «зелений тест» не може приховати дефект, якого ніхто не передбачив.
final class KeyboardUITests: XCTestCase {
    private var app: XCUIApplication!

    override func setUpWithError() throws { continueAfterFailure = true }

    private func pause(_ s: TimeInterval) { Thread.sleep(forTimeInterval: s) }

    private func open(_ nav: String, until label: String) {
        app = XCUIApplication()
        app.launchEnvironment["KB_NAV"] = nav
        app.launchEnvironment["KB_OPTS"] = ProcessInfo.processInfo.environment["KB_OPTS"] ?? ""
        app.launch()
        XCTAssertTrue(field(label).waitForExistence(timeout: 90), "екран не відкрився: \(label)")
        pause(1.2)
    }

    private var web: XCUIElement { app.webViews.firstMatch }

    private func field(_ label: String) -> XCUIElement {
        let p = NSPredicate(format: "label == %@", label)
        let t = web.textFields.matching(p).firstMatch
        return t.exists ? t : (web.textViews.matching(p).firstMatch.exists ? web.textViews.matching(p).firstMatch : t)
    }

    /// Тап у середину елемента за координатами: `tap()` сам прокручував би вебвʼю до елемента.
    @discardableResult
    private func tap(_ e: XCUIElement) -> CGRect {
        let f = e.frame
        app.coordinate(withNormalizedOffset: .zero).withOffset(CGVector(dx: f.midX, dy: f.midY)).tap()
        return f
    }

    private func tapAt(_ x: CGFloat, _ y: CGFloat) {
        app.coordinate(withNormalizedOffset: .zero).withOffset(CGVector(dx: x, dy: y)).tap()
    }

    private func drag(fromY: CGFloat, toY: CGFloat) {
        let W = app.frame.width
        let a = app.coordinate(withNormalizedOffset: .zero).withOffset(CGVector(dx: W * 0.5, dy: fromY))
        let b = app.coordinate(withNormalizedOffset: .zero).withOffset(CGVector(dx: W * 0.5, dy: toY))
        a.press(forDuration: 0.05, thenDragTo: b, withVelocity: .default, thenHoldForDuration: 0.1)
    }

    /// Прокрутити пальцем, доки поле не стане у видимій частині: на малому екрані воно під клавіатурою, і тап
    /// за координатами влучив би в клавішу, а не в поле (так на iPhone SE зміна клавіатур не перевірялась узагалі).
    private func bring(_ label: String) -> XCUIElement { bring(field(label)) }

    private func bring(_ e: XCUIElement) -> XCUIElement {
        for _ in 0..<8 {
            let top = web.frame.minY + 60
            let bottom = app.keyboards.count > 0 ? app.keyboards.firstMatch.frame.minY : app.frame.height
            let y = e.frame.midY
            if y > top && y < bottom - 24 { break }
            let mid = (top + bottom) / 2, half = min(60, (bottom - top) / 2 - 12) * (y <= top ? -1 : 1)
            drag(fromY: mid + half, toY: mid - half); pause(0.7)
        }
        return e
    }

    /// `<input type="date">`: у дереві доступності він не текстове поле, а роль у різних iOS різна.
    private func dateField(_ label: String) -> XCUIElement {
        web.descendants(matching: .any).matching(NSPredicate(format: "label BEGINSWITH %@", label)).firstMatch
    }

    /// Поле екрана ліворуч від карток: тут не буває нічого, крім порожнього місця.
    private func tapOutside() { tapAt(5, web.frame.minY + 100) }

    private func type(_ s: String) {
        for ch in s {
            let k = app.keyboards.keys[String(ch)]
            if k.exists && k.isHittable { k.tap() } else { app.typeText(String(ch)) }
        }
    }

    /// Шлях із запису власника: «Здати в оренду», літерна клавіатура → цифрова → закриття.
    func testRent() {
        open("БЦ Рубін|Офіс 102|Здати в оренду", until: "Орендар")
        tap(field("Орендар")); pause(1.6)
        app.typeText("Про"); pause(0.8)
        tap(bring("Орендна ставка")); pause(1.4)
        type("88"); pause(1.0)
        tap(bring("Ставка експлуатаційних")); pause(1.2)
        // повз поле — клавіатура закривається
        tapOutside(); pause(1.8)
        tap(bring("Орендна ставка")); pause(1.6)
        tap(bring("Орендар")); pause(1.4)
        tapOutside(); pause(1.8)
    }

    /// Лише перемикання клавіатур: літерна ↔ цифрова, у верхній і нижній половині видимої частини.
    func testSwitch() {
        open("БЦ Рубін|Офіс 102|@Редагувати обʼєкт", until: "Назва обʼєкта")
        tap(field("Адреса")); pause(1.5)
        tap(bring("Корисна площа, м²")); pause(1.4)
        type("4"); pause(0.6)
        tap(bring("Розрахункова площа, м²")); pause(1.0)
        tap(bring("Орендодавець")); pause(1.3)
        tap(bring("Корисна площа, м²")); pause(1.4)
        tapOutside(); pause(1.4)
    }

    /// Екран зі списком, таббаром і «створити»: пошук вище середини, під ним — хром, якого під час набору немає.
    func testSearch() {
        open("БЦ Рубін", until: "Пошук обʼєкта...")
        tap(field("Пошук обʼєкта...")); pause(1.8)
        app.typeText("102"); pause(1.0)
        tapOutside(); pause(1.8)
        tap(field("Пошук обʼєкта...")); pause(1.6)
        app.typeText("\n"); pause(1.8)
        XCTAssertEqual(app.keyboards.count, 0, "клавіша вводу не закрила клавіатуру")
    }

    /// Клавіша вводу закриває літерну клавіатуру й підписана «Готово» (`enterkeyhint`).
    func testEnter() {
        open("БЦ Рубін|Офіс 102|@Редагувати обʼєкт", until: "Назва обʼєкта")
        tap(field("Адреса")); pause(1.8)
        let keys = app.keyboards.buttons.allElementsBoundByIndex.map { $0.label } + app.keyboards.keys.allElementsBoundByIndex.suffix(4).map { $0.label }
        print("Test Case клавіші: \(keys)")
        app.typeText("\n"); pause(1.8)
        XCTAssertEqual(app.keyboards.count, 0, "клавіша вводу не закрила клавіатуру")
    }

    /// Відкрити й закрити поспіль, літерна й цифрова по черзі: чи не накопичується зсув і за скільки екран
    /// домальовується, коли клавіатура йде. Один раз тут замало: на раннері час скаче вдесятеро.
    func testCycle() {
        open("БЦ Рубін|Офіс 102|@Редагувати обʼєкт", until: "Назва обʼєкта")
        for i in 0..<6 {
            tap(bring(i % 2 == 0 ? "Назва обʼєкта" : "Корисна площа, м²")); pause(1.6)
            tapOutside(); pause(1.6)
        }
    }

    private func pinch(_ scale: CGFloat) { web.pinch(withScale: scale, velocity: scale > 1 ? 1.5 : -1.5); pause(1.2) }

    /// Випадковий щипок двома пальцями — до набору й посеред нього. Масштабу в застосунку немає, тож не мусить
    /// змінитись нічого. `testPinch:zoomable` — та сама пригода в клієнта, який на заборону не зважає.
    func testPinch() {
        open("БЦ Рубін|Офіс 102|Здати в оренду", until: "Орендар")
        pinch(1.6); pinch(0.3)
        tap(field("Орендар")); pause(1.6)
        app.typeText("Про"); pause(0.6)
        pinch(1.3); pinch(0.3)
        tap(bring("Орендна ставка")); pause(1.4)
        tapOutside(); pause(1.8)
    }

    /// Текст → дата → текст: календар — не клавіатура, а перехід між ними робить кожен, хто здає в оренду.
    func testDates() {
        open("БЦ Рубін|Офіс 102|Здати в оренду", until: "Орендар")
        tap(field("Орендар")); pause(1.6)
        app.typeText("Про"); pause(0.6)
        print("Test Case дата: тип \(dateField("Договір від").elementType.rawValue) \(dateField("Договір від").frame)")
        tap(bring(dateField("Договір від"))); pause(2.4)
        tapOutside(); pause(1.4)                          // перший тап повз — закриває календар
        tap(bring("Орендна ставка")); pause(1.6)
        type("8"); pause(0.6)
        tap(bring(dateField("Договір до"))); pause(2.4)
        tapOutside(); pause(1.4)
        tap(bring("Орендар")); pause(1.6)
        tapOutside(); pause(1.8)
    }

    /// Натиснули саму дію, не ховаючи клавіатури: поле зникає разом з екраном, а `focusout` WebKit на це не шле.
    func testSubmit() {
        open("БЦ Рубін|Офіс 102|Здати в оренду", until: "Орендар")
        tap(field("Орендар")); pause(1.6)
        app.typeText("Про"); pause(0.8)
        let b = web.buttons["Здати в оренду"].firstMatch
        print("Test Case кнопка: \(b.exists) \(b.frame)")
        tap(bring(b)); pause(3.5)
        print("Test Case клавіатур після дії: \(app.keyboards.count)")
    }

    /// Повернули телефон посеред набору — і назад; удруге сховали клавіатуру вже в альбомі.
    func testRotate() {
        open("БЦ Рубін|Офіс 102|Здати в оренду", until: "Орендар")
        tap(field("Орендар")); pause(1.6)
        app.typeText("Про"); pause(0.8)
        XCUIDevice.shared.orientation = .landscapeRight; pause(2.8)
        XCUIDevice.shared.orientation = .portrait; pause(2.8)
        tap(bring("Орендна ставка")); pause(1.6)
        XCUIDevice.shared.orientation = .landscapeRight; pause(2.8)
        tapOutside(); pause(1.8)
        XCUIDevice.shared.orientation = .portrait; pause(2.2)
    }

    /// Вийшли посеред набору — глянути номер у чаті — і повернулись: клавіатура й екран мусять стояти, як стояли.
    func testAway() {
        open("БЦ Рубін|Офіс 102|Здати в оренду", until: "Орендар")
        tap(field("Орендар")); pause(1.6)
        app.typeText("Про"); pause(0.8)
        XCUIDevice.shared.press(.home); pause(2.5)
        app.activate(); pause(2.5)
        print("Test Case клавіатура після повернення: \(app.keyboards.count)")
        tap(bring("Орендна ставка")); pause(1.6)
        type("8"); pause(0.8)
        XCUIDevice.shared.press(.home); pause(2.5)
        app.activate(); pause(2.5)
        tapOutside(); pause(1.8)
    }

    /// Довга форма: поле внизу екрана (його накриває клавіатура), прокрутка, багаторядкове поле, «Зберегти».
    func testEdit() {
        open("БЦ Рубін|Офіс 102|@Редагувати обʼєкт", until: "Назва обʼєкта")
        let H = app.frame.height
        tap(field("Назва обʼєкта")); pause(1.6)
        tap(field("Поверх")); pause(1.2)
        tapOutside(); pause(1.8)
        let low = ["Ставка експлуатаційних за м²", "Орендна ставка за м²", "Розрахункова площа, м²", "Корисна площа, м²", "Орендодавець", "Адреса"]
        for l in low {
            let e = field(l)
            if e.exists, e.frame.midY > H * 0.55, e.frame.midY < H * 0.93 { tap(e); pause(2.2); type("4"); pause(1.0); break }
        }
        drag(fromY: H * 0.45, toY: H * 0.25); pause(1.0)
        tapOutside(); pause(1.8)
        drag(fromY: H * 0.8, toY: H * 0.2); pause(0.8)
        drag(fromY: H * 0.8, toY: H * 0.2); pause(0.8)
        let d = field("Опис обʼєкта")
        if d.exists { tap(d); pause(2.2); app.typeText("Тест"); pause(1.2) }
        tapOutside(); pause(1.8)
    }
}
