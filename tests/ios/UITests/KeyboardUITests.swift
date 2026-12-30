import XCTest

// Справжні тапи по справжніх полях. Перевірок тут немає навмисно: установка ЗНІМАЄ, що бачить
// людина (відео + покадровий журнал), а висновки робить tests/ios/analyze.py — на старому й новому
// коді однаково, тож «зелений тест» не може приховати дефект, якого ніхто не передбачив.
final class KeyboardUITests: XCTestCase {
    private var app: XCUIApplication!

    override func setUpWithError() throws { continueAfterFailure = true }

    private func pause(_ s: TimeInterval) { Thread.sleep(forTimeInterval: s) }

    private func open(_ nav: String, until label: String) {
        app = XCUIApplication()
        app.launchEnvironment["KB_NAV"] = nav
        app.launchEnvironment["KB_PATCH"] = ProcessInfo.processInfo.environment["KB_PATCH"] ?? ""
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
        tap(field("Орендна ставка")); pause(1.4)
        type("88"); pause(1.0)
        tap(field("Ставка експлуатаційних")); pause(1.2)
        // повз поле — клавіатура закривається
        tapAt(app.frame.width * 0.5, app.frame.height * 0.50); pause(1.8)
        tap(field("Орендна ставка")); pause(1.6)
        tap(field("Орендар")); pause(1.4)
        tapAt(app.frame.width * 0.5, app.frame.height * 0.50); pause(1.8)
    }

    /// Лише перемикання клавіатур: літерна ↔ цифрова, у верхній і нижній половині видимої частини.
    func testSwitch() {
        open("БЦ Рубін|Офіс 102|@Редагувати обʼєкт", until: "Назва обʼєкта")
        tap(field("Адреса")); pause(1.5)
        drag(fromY: app.frame.height * 0.45, toY: app.frame.height * 0.45 - 170); pause(0.9)
        tap(field("Корисна площа, м²")); pause(1.4)
        type("4"); pause(0.6)
        tap(field("Розрахункова площа, м²")); pause(1.0)
        tap(field("Орендодавець")); pause(1.3)
        tap(field("Корисна площа, м²")); pause(1.4)
        tapAt(6, app.frame.height * 0.42); pause(1.4)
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

    /// Довга форма: поле внизу екрана (його накриває клавіатура), прокрутка, багаторядкове поле, «Зберегти».
    func testEdit() {
        open("БЦ Рубін|Офіс 102|@Редагувати обʼєкт", until: "Назва обʼєкта")
        let H = app.frame.height
        tap(field("Назва обʼєкта")); pause(1.6)
        tap(field("Поверх")); pause(1.2)
        tapAt(8, H * 0.40); pause(1.8)
        let low = ["Ставка експлуатаційних за м²", "Орендна ставка за м²", "Розрахункова площа, м²", "Корисна площа, м²", "Орендодавець", "Адреса"]
        for l in low {
            let e = field(l)
            if e.exists, e.frame.midY > H * 0.55, e.frame.midY < H * 0.93 { tap(e); pause(2.2); type("4"); pause(1.0); break }
        }
        drag(fromY: H * 0.45, toY: H * 0.25); pause(1.0)
        tapAt(8, H * 0.40); pause(1.8)
        drag(fromY: H * 0.8, toY: H * 0.2); pause(0.8)
        drag(fromY: H * 0.8, toY: H * 0.2); pause(0.8)
        let d = field("Опис обʼєкта")
        if d.exists { tap(d); pause(2.2); app.typeText("Тест"); pause(1.2) }
        tapAt(4, H * 0.30); pause(1.8)
    }
}
