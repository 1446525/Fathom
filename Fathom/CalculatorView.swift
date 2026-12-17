//
//  CalculatorView.swift
//  Fathom
//

import SwiftUI
import UIKit

/// A working calculator, the decoy face of the app. Entering the secret
/// expression `45+45=` reveals the real interface instead of showing the sum.
struct CalculatorView: View {
    var onSecret: () -> Void

    @State private var display = "0"
    @State private var expression = ""
    @State private var typing = false
    @State private var pending: Pending?
    @State private var afterEquals = false

    private static let secretExpression = "45+45="
    private static let operators: Set<String> = ["+", "−", "×", "÷"]

    private struct Pending {
        let lhs: Double
        let op: Operation
    }

    private enum Operation: String {
        case add = "+"
        case subtract = "−"
        case multiply = "×"
        case divide = "÷"

        var symbol: String { rawValue }

        func apply(_ a: Double, _ b: Double) -> Double {
            switch self {
            case .add: return a + b
            case .subtract: return a - b
            case .multiply: return a * b
            case .divide: return b == 0 ? .nan : a / b
            }
        }
    }

    var body: some View {
        GeometryReader { geo in
            let buttonSize = (geo.size.width - 12 * 5) / 4

            VStack(spacing: 0) {
                Spacer(minLength: 0)

                VStack(alignment: .trailing, spacing: 4) {
                    Text(expression.isEmpty ? " " : expression)
                        .font(.system(size: 18, weight: .medium))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.5)
                    Text(display)
                        .font(.system(size: 72, weight: .light, design: .rounded))
                        .foregroundStyle(.white)
                        .lineLimit(1)
                        .minimumScaleFactor(0.4)
                }
                .padding(.horizontal, 28)
                .padding(.bottom, 12)
                .frame(maxWidth: .infinity, alignment: .trailing)

                VStack(spacing: 12) {
                    HStack(spacing: 12) {
                        padButton("AC", size: buttonSize, background: Color(white: 0.62), foreground: .black)
                        padButton("±", size: buttonSize, background: Color(white: 0.62), foreground: .black)
                        padButton("%", size: buttonSize, background: Color(white: 0.62), foreground: .black)
                        padButton("÷", size: buttonSize, background: Self.operatorColor)
                    }
                    HStack(spacing: 12) {
                        padButton("7", size: buttonSize, background: Self.digitColor)
                        padButton("8", size: buttonSize, background: Self.digitColor)
                        padButton("9", size: buttonSize, background: Self.digitColor)
                        padButton("×", size: buttonSize, background: Self.operatorColor)
                    }
                    HStack(spacing: 12) {
                        padButton("4", size: buttonSize, background: Self.digitColor)
                        padButton("5", size: buttonSize, background: Self.digitColor)
                        padButton("6", size: buttonSize, background: Self.digitColor)
                        padButton("−", size: buttonSize, background: Self.operatorColor)
                    }
                    HStack(spacing: 12) {
                        padButton("1", size: buttonSize, background: Self.digitColor)
                        padButton("2", size: buttonSize, background: Self.digitColor)
                        padButton("3", size: buttonSize, background: Self.digitColor)
                        padButton("+", size: buttonSize, background: Self.operatorColor)
                    }
                    HStack(spacing: 12) {
                        padButton("0", size: buttonSize, background: Self.digitColor, width: buttonSize * 2 + 12)
                        padButton(".", size: buttonSize, background: Self.digitColor)
                        padButton("=", size: buttonSize, background: Self.operatorColor)
                    }
                }
                .padding(.horizontal, 12)
                .padding(.bottom, 24)
            }
            .background(Color.black.ignoresSafeArea())
        }
    }

    private static let digitColor = Color(white: 0.18)
    private static let operatorColor = Color(red: 1.0, green: 0.584, blue: 0.11)

    // MARK: - Buttons

    private func padButton(
        _ label: String,
        size: CGFloat,
        background: Color,
        foreground: Color = .white,
        width: CGFloat? = nil
    ) -> some View {
        Button {
            tap(label)
        } label: {
            Text(label)
                .font(.system(size: 34, weight: .regular))
                .foregroundStyle(foreground)
                .frame(width: width ?? size, height: size)
                .background(
                    Capsule().fill(background)
                )
        }
        .buttonStyle(.plain)
        .accessibilityLabel(label == "AC" ? "All clear" : label)
    }

    // MARK: - Key handling

    private func tap(_ label: String) {
        UIImpactFeedbackGenerator(style: .light).impactOccurred()

        switch label {
        case "AC":
            clear()
        case "±":
            negate()
        case "%":
            percent()
        case "=":
            equals()
        case ".":
            decimalPoint()
        case let op where Self.operators.contains(op):
            setOp(Operation(rawValue: op)!)
        default:
            digit(label)
        }
    }

    private func clear() {
        display = "0"
        expression = ""
        typing = false
        pending = nil
        afterEquals = false
    }

    private func digit(_ d: String) {
        if afterEquals { clear() }
        if typing {
            if display == "0" {
                display = d
            } else if display.count < 12 {
                display += d
            }
        } else {
            display = d == "0" ? "0" : d
            typing = true
        }
        expression += d
    }

    private func decimalPoint() {
        if afterEquals { clear() }
        if typing {
            guard !display.contains(".") else { return }
            display += "."
        } else {
            display = "0."
            typing = true
        }
        expression += "."
    }

    private func setOp(_ op: Operation) {
        if afterEquals {
            // Continuing a calculation with the result starts a fresh expression.
            afterEquals = false
            pending = nil
            expression = ""
        }
        let value = Double(display) ?? 0
        if let existing = pending {
            if typing {
                let result = existing.op.apply(existing.lhs, value)
                guard result.isFinite else {
                    display = "Error"
                    pending = nil
                    typing = false
                    expression = ""
                    return
                }
                display = Self.format(result)
                pending = Pending(lhs: result, op: op)
            } else {
                pending = Pending(lhs: existing.lhs, op: op)
            }
        } else {
            pending = Pending(lhs: value, op: op)
        }
        typing = false
        if expression.count > 1 && Self.operators.contains(String(expression.suffix(1))) {
            expression = String(expression.dropLast())
        }
        expression += op.symbol
    }

    private func equals() {
        expression += "="
        let fullExpression = expression
        if let existing = pending {
            let value = Double(display) ?? 0
            let result = existing.op.apply(existing.lhs, value)
            pending = nil
            typing = false
            afterEquals = true
            display = Self.format(result)
        } else {
            typing = false
            afterEquals = true
        }

        if fullExpression == Self.secretExpression {
            clear()
            onSecret()
        }
    }

    private func negate() {
        guard display != "Error" else { return }
        if display.hasPrefix("-") {
            display.removeFirst()
        } else if display != "0" {
            display = "-" + display
        }
    }

    private func percent() {
        guard let value = Double(display), value.isFinite else { return }
        display = Self.format(value / 100)
    }

    // MARK: - Formatting

    private static func format(_ value: Double) -> String {
        guard value.isFinite else { return "Error" }
        if abs(value) >= 1e12 {
            return String(format: "%.4g", value)
        }
        let rounded = (value * 1e9).rounded() / 1e9
        if rounded == rounded.rounded() {
            return String(Int64(rounded))
        }
        var text = String(format: "%.9f", rounded)
        while text.hasSuffix("0") { text.removeLast() }
        if text.hasSuffix(".") { text.removeLast() }
        return text
    }
}
