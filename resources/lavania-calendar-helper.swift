import EventKit
import Foundation

// Strictly read-only Apple Calendar (EventKit) helper for Lavania.
// Never modifies, creates, or deletes any calendar or event.

private func writeStderr(_ message: String) {
    FileHandle.standardError.write(Data((message + "\n").utf8))
}

private func writeJSONLine(_ object: [String: Any]) -> Bool {
    guard JSONSerialization.isValidJSONObject(object),
          let data = try? JSONSerialization.data(
              withJSONObject: object,
              options: [.sortedKeys]
          ) else {
        return false
    }
    FileHandle.standardOutput.write(data)
    FileHandle.standardOutput.write(Data("\n".utf8))
    return true
}

private func fail(_ message: String, code: Int32 = 1) -> Never {
    writeStderr("lavania-calendar-helper error: \(message)")
    exit(code)
}

private func permissionStatusString() -> String {
    let status = EKEventStore.authorizationStatus(for: .event)
    switch status {
    case .fullAccess:
        return "authorized"
    case .notDetermined:
        return "not_determined"
    case .restricted:
        return "restricted"
    case .denied, .writeOnly:
        return "denied"
    @unknown default:
        return "denied"
    }
}

private func parseISO8601Date(_ value: String) -> Date? {
    let fractional = ISO8601DateFormatter()
    fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    if let parsed = fractional.date(from: value) {
        return parsed
    }
    let standard = ISO8601DateFormatter()
    standard.formatOptions = [.withInternetDateTime]
    return standard.date(from: value)
}

private func formatISO8601(_ date: Date) -> String {
    let formatter = ISO8601DateFormatter()
    formatter.timeZone = TimeZone(secondsFromGMT: 0)
    formatter.formatOptions = [.withInternetDateTime]
    return formatter.string(from: date)
}

private func parseNonNegativeDays(_ raw: String, flag: String) -> Int {
    guard let value = Int(raw), value >= 0, value <= 3650 else {
        fail("Invalid value for \(flag): expected an integer between 0 and 3650.")
    }
    return value
}

private func run() {
    let args = Array(CommandLine.arguments.dropFirst())

    if args.contains("--help") || args.contains("-h") {
        let usage = """
        Usage:
          lavania-calendar-helper --check-permission
          lavania-calendar-helper [--days-back N] [--days-forward M] [--start ISO8601 --end ISO8601]
        """
        FileHandle.standardOutput.write(Data((usage + "\n").utf8))
        exit(0)
    }

    if args.contains("--check-permission") {
        let status = permissionStatusString()
        if !writeJSONLine(["status": status]) {
            fail("Failed to serialize calendar permission status.")
        }
        exit(0)
    }

    var daysBack = 30
    var daysForward = 14
    var explicitStart: Date?
    var explicitEnd: Date?

    var index = 0
    while index < args.count {
        let arg = args[index]
        switch arg {
        case "--days-back":
            guard index + 1 < args.count else {
                fail("Missing integer value after --days-back.")
            }
            daysBack = parseNonNegativeDays(args[index + 1], flag: "--days-back")
            index += 2
        case "--days-forward":
            guard index + 1 < args.count else {
                fail("Missing integer value after --days-forward.")
            }
            daysForward = parseNonNegativeDays(args[index + 1], flag: "--days-forward")
            index += 2
        case "--start":
            guard index + 1 < args.count else {
                fail("Missing ISO-8601 timestamp after --start.")
            }
            guard let parsed = parseISO8601Date(args[index + 1]) else {
                fail("Invalid ISO-8601 timestamp for --start.")
            }
            explicitStart = parsed
            index += 2
        case "--end":
            guard index + 1 < args.count else {
                fail("Missing ISO-8601 timestamp after --end.")
            }
            guard let parsed = parseISO8601Date(args[index + 1]) else {
                fail("Invalid ISO-8601 timestamp for --end.")
            }
            explicitEnd = parsed
            index += 2
        default:
            fail("Unrecognized argument: \(arg)")
        }
    }

    let status = permissionStatusString()
    guard status == "authorized" else {
        fail(
            "Calendar access is not authorized (status: \(status)). "
                + "Grant Calendar permission in System Settings > Privacy & Security > Calendars.",
            code: 2
        )
    }

    let now = Date()
    let calendar = Calendar(identifier: .gregorian)
    let startDate = explicitStart
        ?? calendar.date(byAdding: .day, value: -daysBack, to: now)
        ?? now.addingTimeInterval(TimeInterval(-daysBack * 86_400))
    let endDate = explicitEnd
        ?? calendar.date(byAdding: .day, value: daysForward, to: now)
        ?? now.addingTimeInterval(TimeInterval(daysForward * 86_400))

    if endDate < startDate {
        fail("The end date must not precede the start date.")
    }

    let store = EKEventStore()
    let predicate = store.predicateForEvents(withStart: startDate, end: endDate, calendars: nil)
    let events = store.events(matching: predicate).sorted { lhs, rhs in
        if lhs.startDate != rhs.startDate {
            return lhs.startDate < rhs.startDate
        }
        return (lhs.title ?? "") < (rhs.title ?? "")
    }

    for event in events {
        let startISO = formatISO8601(event.startDate)
        let endISO = formatISO8601(event.endDate)
        let baseID = event.eventIdentifier ?? event.calendarItemIdentifier
        let uniqueID = event.hasRecurrenceRules ? "\(baseID)@\(startISO)" : baseID

        let payload: [String: Any] = [
            "id": uniqueID,
            "calendar_name": event.calendar?.title ?? "Calendar",
            "title": event.title ?? "(Untitled Event)",
            "start_at": startISO,
            "end_at": endISO,
            "is_all_day": event.isAllDay,
            "location": event.location ?? NSNull(),
            "notes": event.notes ?? NSNull(),
            "attendees_count": event.attendees?.count ?? 0,
        ]
        if !writeJSONLine(payload) {
            writeStderr("lavania-calendar-helper warning: skipped unserializable event \(uniqueID)")
        }
    }
}

run()
