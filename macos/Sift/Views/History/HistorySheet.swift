import SwiftUI

struct HistorySheet: View {
    @Environment(AppState.self) private var appState
    @Environment(\.dismiss) private var dismiss

    @State private var entries: [AuditEntry]?
    @State private var action: AuditAction?
    @State private var failedOnly = false
    @State private var query = ""
    @State private var hasMore = false
    @State private var isLoadingMore = false
    @State private var errorMessage: String?

    private static let pageSize = 100

    private struct Filter: Equatable {
        var action: AuditAction?
        var failedOnly: Bool
        var query: String
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Image(systemName: "clock.arrow.circlepath")
                    .foregroundStyle(.secondary)
                VStack(alignment: .leading, spacing: 2) {
                    Text("History")
                        .font(.title3.bold())
                    Text("Every action Sift took on your mail or on your behalf.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button {
                    Task { await reload() }
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .help("Refresh")
                Button("Done") { dismiss() }
                    .keyboardShortcut(.cancelAction)
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 14)

            Divider()

            HStack(spacing: 12) {
                TextField("Search sender or subject", text: $query)
                    .textFieldStyle(.roundedBorder)
                Picker("Action", selection: $action) {
                    Text("All Actions").tag(AuditAction?.none)
                    ForEach(AuditAction.allCases, id: \.self) { action in
                        Text(action.filterTitle).tag(AuditAction?.some(action))
                    }
                }
                .labelsHidden()
                .frame(width: 170)
                Toggle("Failed Only", isOn: $failedOnly)
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 10)

            Divider()

            if let errorMessage {
                HStack {
                    Text(errorMessage)
                        .font(.caption)
                        .foregroundStyle(.red)
                    Spacer()
                }
                .padding(.horizontal, 20)
                .padding(.vertical, 8)
                Divider()
            }

            content
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .frame(width: 760, height: 600)
        .task(id: Filter(action: action, failedOnly: failedOnly, query: query)) {
            if entries != nil {
                try? await Task.sleep(for: .milliseconds(300))
                if Task.isCancelled {
                    return
                }
            }
            await reload()
        }
    }

    @ViewBuilder
    private var content: some View {
        if let entries {
            if entries.isEmpty {
                VStack(spacing: 10) {
                    Image(systemName: "clock")
                        .font(.system(size: 36))
                        .foregroundStyle(.secondary)
                    Text(isFiltered ? "No matching actions" : "No actions yet")
                        .font(.headline)
                    Text(isFiltered ? "Try a different search or filter." : "Actions appear here as Sift moves, deletes, archives, unsubscribes, or reports mail.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
            } else {
                List {
                    ForEach(entries) { entry in
                        row(entry)
                            .onAppear {
                                if entry.id == entries.last?.id {
                                    Task { await loadMore() }
                                }
                            }
                    }
                    if isLoadingMore {
                        HStack {
                            Spacer()
                            ProgressView().controlSize(.small)
                            Spacer()
                        }
                    }
                }
            }
        } else {
            ProgressView("Loading history…")
        }
    }

    private var isFiltered: Bool {
        action != nil || failedOnly || !query.trimmingCharacters(in: .whitespaces).isEmpty
    }

    private func row(_ entry: AuditEntry) -> some View {
        let kind = AuditAction(rawValue: entry.action)
        let failed = entry.outcome != "ok"
        return HStack(alignment: .top, spacing: 12) {
            Image(systemName: kind?.symbol ?? "questionmark.circle")
                .foregroundStyle(failed ? Color.red : Color.secondary)
                .frame(width: 20)
                .padding(.top, 2)
            VStack(alignment: .leading, spacing: 2) {
                HStack(alignment: .firstTextBaseline) {
                    Text(entry.subject.isEmpty ? "(No subject)" : entry.subject)
                        .font(.callout.weight(.medium))
                        .lineLimit(1)
                    Spacer()
                    Text(Self.formatDate(entry.occurredAt))
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                if !entry.sender.isEmpty {
                    Text(entry.sender)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                Text(summary(entry, kind: kind))
                    .font(.caption)
                    .foregroundStyle(failed ? Color.red : Color.primary)
                    .lineLimit(2)
                if !entry.detail.isEmpty, kind != .unsubscribe {
                    Text(entry.detail)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
                if !entry.error.isEmpty {
                    Text(entry.error)
                        .font(.caption)
                        .foregroundStyle(.red)
                        .lineLimit(4)
                        .textSelection(.enabled)
                }
            }
        }
        .padding(.vertical, 4)
    }

    private func summary(_ entry: AuditEntry, kind: AuditAction?) -> String {
        var description: String = switch kind {
        case .junk, .archive:
            "Moved from \(entry.fromMailbox) to \(entry.toMailbox)"
        case .delete:
            "Deleted permanently from \(entry.fromMailbox)"
        case .unsubscribe:
            entry.detail.isEmpty ? "Unsubscribed" : "Unsubscribed from \(entry.detail)"
        case .abuseReport:
            "Sent abuse report"
        case nil:
            entry.action
        }
        switch entry.outcome {
        case "failed": description = "Failed: " + description
        case "partial": description = "Partly failed: " + description
        default: break
        }
        var parts = [description]
        if !entry.categoryID.isEmpty {
            let name = appState.categories.first { $0.id == entry.categoryID }?.name ?? entry.categoryID
            parts.append(entry.confidence > 0 ? "\(name) \(Int((entry.confidence * 100).rounded()))%" : name)
        }
        parts.append(Self.triggerTitle(entry.trigger))
        return parts.joined(separator: " · ")
    }

    private static func triggerTitle(_ trigger: String) -> String {
        switch trigger {
        case "realtime": "New mail"
        case "scan": "Historical scan"
        case "user": "By you"
        case "auto": "Automatic"
        case "abuse_sync": "Abuse reply sync"
        default: trigger
        }
    }

    private static func formatDate(_ raw: String) -> String {
        guard let date = ISO8601DateFormatter().date(from: raw) else { return raw }
        return date.formatted(date: .abbreviated, time: .shortened)
    }

    private func fetch(before: Int64?) async throws -> [AuditEntry] {
        guard let client = appState.apiClient else { return [] }
        return try await client.listAudit(
            action: action?.rawValue,
            failedOnly: failedOnly,
            query: query.trimmingCharacters(in: .whitespaces),
            before: before,
            limit: Self.pageSize
        )
    }

    private func reload() async {
        do {
            let page = try await fetch(before: nil)
            entries = page
            hasMore = page.count == Self.pageSize
            errorMessage = nil
        } catch is CancellationError {
        } catch {
            errorMessage = "Could not load history: \(error.localizedDescription)"
        }
    }

    private func loadMore() async {
        guard hasMore, !isLoadingMore, let last = entries?.last else { return }
        isLoadingMore = true
        defer { isLoadingMore = false }
        do {
            let page = try await fetch(before: last.id)
            entries?.append(contentsOf: page)
            hasMore = page.count == Self.pageSize
            errorMessage = nil
        } catch {
            errorMessage = "Could not load more history: \(error.localizedDescription)"
        }
    }
}

enum AuditAction: String, CaseIterable {
    case junk
    case delete
    case archive
    case unsubscribe
    case abuseReport = "abuse_report"

    var filterTitle: String {
        switch self {
        case .junk: "Moved to Junk"
        case .delete: "Deleted"
        case .archive: "Archived"
        case .unsubscribe: "Unsubscribed"
        case .abuseReport: "Abuse Reports"
        }
    }

    var symbol: String {
        switch self {
        case .junk: "xmark.bin"
        case .delete: "trash"
        case .archive: "archivebox"
        case .unsubscribe: "envelope.open"
        case .abuseReport: "exclamationmark.triangle"
        }
    }
}
