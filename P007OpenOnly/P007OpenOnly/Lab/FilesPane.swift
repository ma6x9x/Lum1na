import SwiftUI
import UniformTypeIdentifiers
import UIKit

// MARK: - File manager
//
// Full-featured within what the sandbox actually permits: navigate anywhere readable,
// jump by typing a path, bookmark locations, and perform the standard mutations with a
// real write probe behind every claim. Nothing here pretends to reach past L1.

// MARK: Clipboard for copy / move

final class FileClipboard: ObservableObject {
    enum Mode { case none, copy, move }
    @Published private(set) var mode: Mode = .none
    @Published private(set) var paths: [String] = []

    func stage(_ paths: [String], mode: Mode) {
        self.paths = paths
        self.mode = mode
    }

    func clear() {
        paths = []
        mode = .none
    }

    var isEmpty: Bool { paths.isEmpty }
}

// MARK: Bookmarks

final class Bookmarks: ObservableObject {
    @Published private(set) var items: [String] = []

    private let key = "lumina.debugger.bookmarks"

    init() {
        items = UserDefaults.standard.stringArray(forKey: key) ?? []
        if items.isEmpty {
            items = [
                Container.documents.path,
                Container.appSupport.path,
                Container.work.path,
                "/System/Library/Frameworks",
                "/usr/lib",
                "/private/etc",
                "/tmp",
                "/",
            ]
        }
        // The Signing pane imports into this directory; keep it reachable from
        // the file finder even on installs that already saved a bookmark list.
        let credentials = Container.documents.appendingPathComponent("Credentials").path
        if !items.contains(credentials) {
            items.append(credentials)
            persist()
        }
    }

    func add(_ path: String) {
        guard !items.contains(path) else { return }
        items.append(path)
        persist()
    }

    func remove(_ path: String) {
        items.removeAll { $0 == path }
        persist()
    }

    private func persist() {
        UserDefaults.standard.set(items, forKey: key)
    }
}

// MARK: - The pane

struct FilesPane: View {
    @EnvironmentObject private var browser: FileBrowser
    @EnvironmentObject private var clipboard: FileClipboard
    @EnvironmentObject private var bookmarks: Bookmarks

    @State private var jumpShown = false
    @State private var jumpPath = ""
    @State private var newFolderShown = false
    @State private var newFolderName = ""
    @State private var newFileShown = false
    @State private var newFileName = ""
    @State private var renameTarget: FileItem?
    @State private var renameName = ""
    @State private var preview: FileItem?
    @State private var info: FileItem?
    @State private var status: String?
    @State private var confirmDelete: FileItem?
    @State private var confirmBatchDelete = false
    @State private var searchText = ""
    @State private var selecting = false
    @State private var selection = Set<String>()
    @State private var sortMode = 0
    @State private var showImporter = false

    private var visible: [FileItem] {
        var list = browser.items
        if !searchText.isEmpty {
            list = list.filter { $0.name.localizedCaseInsensitiveContains(searchText) }
        }
        switch sortMode {
        case 1: list.sort { $0.size > $1.size }
        case 2: list.sort { ($0.modified ?? .distantPast) > ($1.modified ?? .distantPast) }
        case 3: list.sort { $0.name.localizedStandardCompare($1.name) == .orderedDescending }
        default: break
        }
        return list
    }

    var body: some View {
        VStack(spacing: 0) {
            bookmarkBar
            pathBar
            searchBar

            if let status = status {
                ToolResult(text: status)
                    .padding(.horizontal, 16)
                    .padding(.bottom, 6)
            }

            if let error = browser.error {
                Text(error).font(T.monoSm).foregroundColor(T.bad)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 16).padding(.bottom, 6)
                    .fixedSize(horizontal: false, vertical: true)
            }

            if selecting {
                selectionBar
            }

            if !clipboard.isEmpty {
                clipboardBar
            }

            List {
                ForEach(visible) { item in
                    row(item)
                }
            }
            .listStyle(.plain)
            .scrollContentBackground(.hidden)
            .refreshable { browser.reload() }
        }
        .onChange(of: browser.path) { _, _ in
            selection.removeAll()
            selecting = false
        }
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                if selecting {
                    Button("Done") { exitSelection() }.tint(T.ember)
                } else {
                    Button { showImporter = true } label: {
                        Image(systemName: "square.and.arrow.down")
                    }.tint(T.ember)
                }
                Menu {
                    Button {
                        if selecting { exitSelection() } else { selecting = true }
                    } label: {
                        Label(selecting ? "Done selecting" : "Select multiple",
                              systemImage: selecting ? "checkmark.circle.fill" : "checkmark.circle")
                    }
                    Button { jumpShown = true } label: { Label(t("files.jump"), systemImage: "arrow.right.to.line") }
                    Button { newFolderShown = true } label: { Label(t("files.newFolder"), systemImage: "folder.badge.plus") }
                    Button { newFileShown = true } label: { Label("New file", systemImage: "doc.badge.plus") }
                    Button { showImporter = true } label: { Label("Import files…", systemImage: "square.and.arrow.down") }
                    Divider()
                    Button { bookmarks.add(browser.path); status = tl("✓ 已加入书签") } label: {
                        Label(t("files.bookmarks"), systemImage: "bookmark")
                    }
                    Divider()
                    Picker("", selection: $sortMode) {
                        Text(t("files.name")).tag(0)
                        Text("Size").tag(1)
                        Text("Date").tag(2)
                        Text("Z→A").tag(3)
                    }
                } label: {
                    Image(systemName: "ellipsis.circle")
                }.tint(T.ember)
            }
        }
        .sheet(isPresented: $jumpShown) { jumpSheet }
        .sheet(item: $preview) { item in
            FilePreviewView(item: item).environmentObject(browser)
        }
        .sheet(item: $info) { item in
            FileInfoSheet(item: item, browser: browser)
        }
        .alert(t("files.newFolder"), isPresented: $newFolderShown) {
            TextField(t("files.name"), text: $newFolderName)
            Button(t("common.ok")) {
                if let err = browser.makeDirectory(newFolderName) {
                    status = err
                } else {
                    status = tl("✓ 已创建 ") + "\(newFolderName)"
                }
                newFolderName = ""
            }
            Button(t("files.cancel"), role: .cancel) { newFolderName = "" }
        }
        .alert("New file", isPresented: $newFileShown) {
            TextField("name.txt", text: $newFileName)
            Button(t("common.ok")) {
                let r = browser.createFile(newFileName)
                if let p = r.path {
                    status = "\u{2713} created \(newFileName) — tap to edit"
                    if let target = browser.items.first(where: { $0.name == (p as NSString).lastPathComponent }) {
                        preview = target
                    }
                    _ = p
                } else {
                    status = r.error ?? "create failed"
                }
                newFileName = ""
            }
            Button(t("files.cancel"), role: .cancel) { newFileName = "" }
        }
        .alert(t("files.rename"), isPresented: Binding(
            get: { renameTarget != nil },
            set: { if !$0 { renameTarget = nil } })) {
            TextField(t("files.name"), text: $renameName)
            Button(t("common.ok")) {
                if let target = renameTarget {
                    if let err = browser.rename(target, to: renameName) {
                        status = err
                    } else {
                        status = "✓ \(t("files.renamed")) → \(renameName)"
                    }
                }
                renameTarget = nil
            }
            Button(t("files.cancel"), role: .cancel) { renameTarget = nil }
        }
        .alert("\(t("files.delete"))?", isPresented: Binding(
            get: { confirmDelete != nil },
            set: { if !$0 { confirmDelete = nil } })) {
            Button(t("files.delete"), role: .destructive) {
                if let target = confirmDelete {
                    if let err = browser.delete(target) {
                        status = err
                    } else {
                        status = "✓ \(t("files.deleted")) \(target.name)"
                    }
                }
                confirmDelete = nil
            }
            Button(t("files.cancel"), role: .cancel) { confirmDelete = nil }
        } message: {
            Text(confirmDelete?.path ?? "")
        }
        .alert("Delete \(selection.count) item(s)?", isPresented: $confirmBatchDelete) {
            Button(t("files.delete"), role: .destructive) { deleteSelected() }
            Button(t("files.cancel"), role: .cancel) {}
        } message: {
            Text("Deletes the selected items from \(browser.path). This cannot be undone.")
        }
        .fileImporter(isPresented: $showImporter,
                      allowedContentTypes: [.data],
                      allowsMultipleSelection: true) { result in
            importFiles(result)
        }
    }

    /// Files-app / iCloud import into the directory currently shown. This is
    /// how credentials, IPAs, debs and mlmodelc bundles get into the container
    /// without a Mac.
    private func importFiles(_ result: Result<[URL], Error>) {
        switch result {
        case .failure(let error):
            status = "Import failed: \(error.localizedDescription)"
        case .success(let urls):
            var copied = 0
            var failed: [String] = []
            for src in urls {
                let scoped = src.startAccessingSecurityScopedResource()
                defer { if scoped { src.stopAccessingSecurityScopedResource() } }
                let dst = (browser.path as NSString).appendingPathComponent(src.lastPathComponent)
                do {
                    if FileManager.default.fileExists(atPath: dst) {
                        try FileManager.default.removeItem(atPath: dst)
                    }
                    try FileManager.default.copyItem(atPath: src.path, toPath: dst)
                    copied += 1
                } catch {
                    failed.append("\(src.lastPathComponent): \(error.localizedDescription)")
                }
            }
            browser.reload()
            if failed.isEmpty {
                status = "✓ Imported \(copied) file(s) into \(browser.path)"
            } else {
                status = "✓ \(copied) imported · \(failed.count) failed — \(failed.first ?? "")"
            }
        }
    }

    // MARK: Bars

    private var bookmarkBar: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 7) {
                ForEach(bookmarks.items, id: \.self) { path in
                    Button {
                        browser.chdir(path)
                    } label: {
                        Pill(text: (path as NSString).lastPathComponent.isEmpty ? "/" : (path as NSString).lastPathComponent,
                             color: browser.path == path ? T.ember : .white.opacity(0.45))
                    }
                    .contextMenu {
                        Button(t("files.delete"), role: .destructive) { bookmarks.remove(path) }
                    }
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
        }
    }

    private var pathBar: some View {
        HStack(spacing: 8) {
            Button { browser.up() } label: {
                Image(systemName: "arrow.up").font(.system(size: 12, weight: .bold))
            }.tint(T.ember)

            Button {
                jumpPath = browser.path
                jumpShown = true
            } label: {
                HStack(spacing: 4) {
                    Text(browser.path)
                        .font(T.monoSm)
                        .foregroundColor(.white.opacity(0.5))
                        .lineLimit(1)
                        .truncationMode(.head)
                    Image(systemName: "chevron.down").font(.system(size: 8, weight: .bold))
                        .foregroundColor(.white.opacity(0.3))
                }
            }
            .buttonStyle(.plain)

            Spacer()

            if browser.writable {
                Pill(text: t("files.writable"), color: T.good)
            } else {
                Pill(text: t("files.readonly"), color: T.warn)
            }

            Button { selecting ? exitSelection() : startSelection() } label: {
                Text(selecting ? "Cancel" : "Select")
                    .font(.system(size: 12, weight: .semibold))
                    .padding(.horizontal, 8).padding(.vertical, 4)
                    .background(RoundedRectangle(cornerRadius: 7).fill(T.ember.opacity(0.16)))
            }
            .tint(T.ember)
            .buttonStyle(.plain)

            Button { browser.reload() } label: {
                Image(systemName: "arrow.clockwise").font(.system(size: 12, weight: .bold))
            }.tint(T.ember)
        }
        .padding(.horizontal, 16)
        .padding(.bottom, 6)
    }

    private var searchBar: some View {
        HStack(spacing: 7) {
            Image(systemName: "magnifyingglass").font(.system(size: 11)).foregroundColor(.white.opacity(0.3))
            TextField(t("files.name"), text: $searchText)
                .font(T.monoSm)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            if !searchText.isEmpty {
                Button { searchText = "" } label: {
                    Image(systemName: "xmark.circle.fill").font(.system(size: 11))
                }.tint(.white.opacity(0.3))
            }
            Text("\(visible.count)").font(T.monoSm).foregroundColor(.white.opacity(0.25))
        }
        .padding(.horizontal, 10).padding(.vertical, 7)
        .background(RoundedRectangle(cornerRadius: 9).fill(T.panel))
        .padding(.horizontal, 16)
        .padding(.bottom, 8)
    }

    private var clipboardBar: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 8) {
                Image(systemName: clipboard.mode == .copy ? "doc.on.doc" : "arrow.right.doc.on.clipboard")
                    .font(.system(size: 11))
                    .foregroundColor(T.info)
                Text("\(clipboard.paths.count) staged · \(clipboard.mode == .copy ? t("files.copy") : t("files.move"))")
                    .font(T.monoSm).foregroundColor(.white.opacity(0.75))
                Spacer()
                Button { paste() } label: {
                    Label("\(t("files.paste")) here", systemImage: "doc.badge.plus")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundColor(.white)
                        .padding(.horizontal, 10).padding(.vertical, 5)
                        .background(RoundedRectangle(cornerRadius: 7).fill(T.ember))
                }
                .buttonStyle(.plain)
                Button(t("files.cancel")) { clipboard.clear() }
                    .font(.system(size: 11)).tint(.white.opacity(0.4))
            }
            Text("Staged from another folder? Navigate to the destination above and tap Paste here.")
                .font(.system(size: 10))
                .foregroundColor(.white.opacity(0.38))
                .lineLimit(1)
        }
        .padding(.horizontal, 12).padding(.vertical, 8)
        .background(RoundedRectangle(cornerRadius: 9).fill(T.info.opacity(0.1)))
        .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(T.info.opacity(0.3), lineWidth: 1))
        .padding(.horizontal, 16).padding(.bottom, 8)
    }

    private var allVisibleSelected: Bool {
        !visible.isEmpty && visible.allSatisfy { selection.contains($0.path) }
    }

    private var selectionBar: some View {
        VStack(spacing: 8) {
            HStack(spacing: 10) {
                Text("\(selection.count) selected")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundColor(.white.opacity(0.85))
                Spacer()
                Button(allVisibleSelected ? "Deselect all" : "Select all") {
                    if allVisibleSelected {
                        for item in visible { selection.remove(item.path) }
                    } else {
                        for item in visible { selection.insert(item.path) }
                    }
                }
                .font(.system(size: 12, weight: .semibold)).tint(T.ember)
            }
            HStack(spacing: 8) {
                Button { stageSelected(mode: .move) } label: {
                    Label("Move \(selection.count)", systemImage: "arrow.right.doc.on.clipboard")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundColor(.white)
                        .frame(maxWidth: .infinity).padding(.vertical, 8)
                        .background(RoundedRectangle(cornerRadius: 8).fill(selection.isEmpty ? T.ember.opacity(0.3) : T.ember))
                }
                .buttonStyle(.plain)
                .disabled(selection.isEmpty)

                Button { stageSelected(mode: .copy) } label: {
                    Label("Copy \(selection.count)", systemImage: "doc.on.doc")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundColor(T.ember)
                        .frame(maxWidth: .infinity).padding(.vertical, 8)
                        .background(RoundedRectangle(cornerRadius: 8).fill(T.ember.opacity(selection.isEmpty ? 0.06 : 0.18)))
                }
                .buttonStyle(.plain)
                .disabled(selection.isEmpty)

                Button { confirmBatchDelete = true } label: {
                    Image(systemName: "trash")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundColor(T.bad)
                        .padding(.horizontal, 14).padding(.vertical, 8)
                        .background(RoundedRectangle(cornerRadius: 8).fill(T.bad.opacity(selection.isEmpty ? 0.06 : 0.18)))
                }
                .buttonStyle(.plain)
                .disabled(selection.isEmpty)
            }
        }
        .padding(.horizontal, 12).padding(.vertical, 10)
        .background(RoundedRectangle(cornerRadius: 10).fill(T.ember.opacity(0.09)))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(T.ember.opacity(0.28), lineWidth: 1))
        .padding(.horizontal, 16).padding(.bottom, 8)
    }

    // MARK: Row

    private func row(_ item: FileItem) -> some View {
        let isSel = selection.contains(item.path)
        return Button {
            if selecting {
                if isSel { selection.remove(item.path) } else { selection.insert(item.path) }
            } else if item.isDirectory {
                browser.enter(item)
            } else {
                preview = item
            }
        } label: {
            HStack(spacing: 10) {
                if selecting {
                    Image(systemName: isSel ? "checkmark.circle.fill" : "circle")
                        .font(.system(size: 18, weight: .semibold))
                        .foregroundColor(isSel ? T.ember : .white.opacity(0.32))
                }
                Image(systemName: item.icon)
                    .font(.system(size: 13))
                    .foregroundColor(item.isDirectory ? T.ember : .white.opacity(0.4))
                    .frame(width: 20)
                VStack(alignment: .leading, spacing: 2) {
                    Text(item.name)
                        .font(T.body)
                        .foregroundColor(.white.opacity(0.86))
                        .lineLimit(1)
                    HStack(spacing: 6) {
                        if !item.isDirectory { Text(item.displaySize) }
                        if item.isSymlink { Text("→") }
                        if let m = item.modified {
                            Text(FileBrowser.dateFormatter.string(from: m))
                        }
                    }
                    .font(T.monoSm)
                    .foregroundColor(.white.opacity(0.26))
                }
                Spacer()
                if item.isDirectory {
                    Image(systemName: "chevron.right")
                        .font(.system(size: 10, weight: .bold))
                        .foregroundColor(.white.opacity(0.18))
                }
            }
        }
        .listRowBackground(selecting && isSel ? T.ember.opacity(0.13) : T.panel)
        .contextMenu {
            Button {
                if !selecting { startSelection() }
                selection.insert(item.path)
            } label: { Label("Select multiple", systemImage: "checkmark.circle") }
            Button { info = item } label: { Label(t("files.info"), systemImage: "info.circle") }
            Button {
                renameTarget = item
                renameName = item.name
            } label: { Label(t("files.rename"), systemImage: "pencil") }
            Button {
                clipboard.stage([item.path], mode: .copy)
                status = "✓ \(t("files.copied")) \(item.name)"
            } label: { Label(t("files.copy"), systemImage: "doc.on.doc") }
            if !item.isDirectory {
                Button {
                    UIPasteboard.general.string = FileLoader.tail(at: item.path, maxBytes: 256_000) ?? ""
                    status = "✓ copied tail \(item.name)"
                } label: { Label("Copy contents", systemImage: "doc.on.clipboard") }
            }
            Button {
                clipboard.stage([item.path], mode: .move)
                status = "→ \(t("files.move")) \(item.name)"
            } label: { Label(t("files.move"), systemImage: "arrow.right.doc.on.clipboard") }
            Button { duplicate(item) } label: { Label(t("files.duplicate"), systemImage: "plus.square.on.square") }
            if item.isDirectory {
                Button {
                    bookmarks.add(item.path)
                    status = tl("✓ 书签 ") + "\(item.name)"
                } label: { Label(t("files.bookmarks"), systemImage: "bookmark") }
            }
            Divider()
            Button(role: .destructive) { confirmDelete = item } label: {
                Label(t("files.delete"), systemImage: "trash")
            }
        }
        .swipeActions(edge: .trailing) {
            Button(role: .destructive) { confirmDelete = item } label: {
                Label(t("files.delete"), systemImage: "trash")
            }
            Button {
                renameTarget = item
                renameName = item.name
            } label: { Label(t("files.rename"), systemImage: "pencil") }
                .tint(T.info)
        }
        .swipeActions(edge: .leading) {
            Button {
                clipboard.stage([item.path], mode: .copy)
            } label: { Label(t("files.copy"), systemImage: "doc.on.doc") }
                .tint(T.ember)
        }
    }

    // MARK: Jump sheet

    private var jumpSheet: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    Card {
                        VStack(alignment: .leading, spacing: 8) {
                            SectionLabel(text: t("files.path"))
                            TextField("/path/to/directory", text: $jumpPath)
                                .font(T.mono)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                .padding(9)
                                .background(RoundedRectangle(cornerRadius: 8).fill(T.panelHi))
                            HStack(spacing: 8) {
                                Button(t("files.done")) {
                                    browser.chdir(jumpPath)
                                    jumpShown = false
                                }
                                .font(.system(size: 13, weight: .semibold))
                                .tint(T.ember)
                                Spacer()
                                Button("~/Documents") {
                                    jumpPath = Container.documents.path
                                }.font(T.monoSm).tint(.white.opacity(0.4))
                                Button("/") { jumpPath = "/" }
                                    .font(T.monoSm).tint(.white.opacity(0.4))
                            }
                        }
                    }

                    Card {
                        VStack(alignment: .leading, spacing: 6) {
                            SectionLabel(text: t("files.bookmarks"))
                            ForEach(bookmarks.items, id: \.self) { path in
                                Button {
                                    browser.chdir(path)
                                    jumpShown = false
                                } label: {
                                    HStack(spacing: 8) {
                                        Image(systemName: "folder.fill")
                                            .font(.system(size: 11)).foregroundColor(T.ember)
                                        Text(Container.shortPath(URL(fileURLWithPath: path)))
                                            .font(T.monoSm).foregroundColor(.white.opacity(0.7))
                                            .lineLimit(1).truncationMode(.middle)
                                        Spacer()
                                    }
                                }
                            }
                        }
                    }
                }
                .padding(16)
            }
            .background(T.bg.ignoresSafeArea())
            .navigationTitle(t("files.jump"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button(t("files.cancel")) { jumpShown = false }.tint(T.ember)
                }
            }
        }
    }

    // MARK: Operations

    private func startSelection() {
        selecting = true
        selection.removeAll()
    }

    private func exitSelection() {
        selecting = false
        selection.removeAll()
    }

    private func stageSelected(mode: FileClipboard.Mode) {
        let paths = selection.sorted()
        guard !paths.isEmpty else { return }
        clipboard.stage(paths, mode: mode)
        exitSelection()
        status = mode == .move
            ? "→ Staged \(paths.count) item(s) to move — navigate to the destination folder and tap \"Paste here\""
            : "→ Staged \(paths.count) item(s) to copy — navigate to the destination folder and tap \"Paste here\""
    }

    private func deleteSelected() {
        let fm = FileManager.default
        let paths = selection.sorted()
        var ok = 0
        var failed: [String] = []
        for p in paths {
            do {
                try fm.removeItem(atPath: p)
                ok += 1
            } catch {
                failed.append("\((p as NSString).lastPathComponent): \(error.localizedDescription)")
            }
        }
        browser.reload()
        if failed.isEmpty {
            exitSelection()
            status = "✓ Deleted \(ok) item(s)"
        } else {
            status = "Deleted \(ok) · \(failed.count) failed — \(failed.first ?? "")"
        }
    }

    private func paste() {
        let fm = FileManager.default
        var ok = 0
        var skippedSame = 0
        var failed: [String] = []
        for source in clipboard.paths {
            let name = (source as NSString).lastPathComponent
            let dest = (browser.path as NSString).appendingPathComponent(name)
            guard dest != source else { skippedSame += 1; continue }
            do {
                if fm.fileExists(atPath: dest) {
                    // never silently overwrite
                    let stem = (name as NSString).deletingPathExtension
                    let ext = (name as NSString).pathExtension
                    var n = 2
                    var candidate = dest
                    while fm.fileExists(atPath: candidate) {
                        let newName = ext.isEmpty ? "\(stem) \(n)" : "\(stem) \(n).\(ext)"
                        candidate = (browser.path as NSString).appendingPathComponent(newName)
                        n += 1
                    }
                    if clipboard.mode == .copy {
                        try fm.copyItem(atPath: source, toPath: candidate)
                    } else {
                        try fm.moveItem(atPath: source, toPath: candidate)
                    }
                } else {
                    if clipboard.mode == .copy {
                        try fm.copyItem(atPath: source, toPath: dest)
                    } else {
                        try fm.moveItem(atPath: source, toPath: dest)
                    }
                }
                ok += 1
            } catch {
                failed.append("\(name): \(Container.describe(errno))")
            }
        }
        browser.reload()
        if failed.isEmpty {
            if skippedSame > 0 && ok == 0 {
                status = "Already in this folder (\(skippedSame) skipped) — open a destination folder first, then tap Paste here. Still staged."
            } else {
                status = "✓ \(clipboard.mode == .copy ? t("files.copied") : t("files.moved")) \(ok)"
                    + (skippedSame > 0 ? " (\(skippedSame) skipped — already here)" : "")
                clipboard.clear()
            }
        } else {
            status = failed.joined(separator: " · ")
        }
    }

    private func duplicate(_ item: FileItem) {
        let fm = FileManager.default
        let dir = (item.path as NSString).deletingLastPathComponent
        let stem = (item.name as NSString).deletingPathExtension
        let ext = (item.name as NSString).pathExtension
        var n = 2
        var candidate = ""
        repeat {
            let name = ext.isEmpty ? "\(stem) \(n)" : "\(stem) \(n).\(ext)"
            candidate = (dir as NSString).appendingPathComponent(name)
            n += 1
        } while fm.fileExists(atPath: candidate)

        do {
            try fm.copyItem(atPath: item.path, toPath: candidate)
            browser.reload()
            status = "✓ \(t("files.copied")) \((candidate as NSString).lastPathComponent)"
        } catch {
            status = Container.describe(errno)
        }
    }
}

// MARK: - Info sheet

struct FileInfoSheet: View {
    let item: FileItem
    @ObservedObject var browser: FileBrowser
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    Card {
                        VStack(alignment: .leading, spacing: 2) {
                            ForEach(Array(browser.fileInfo(item).enumerated()), id: \.offset) { _, row in
                                KeyValueRow(key: row.0, value: row.1)
                            }
                        }
                    }
                    if !item.isDirectory {
                        HStack(spacing: 10) {
                            Button("Copy tail") {
                                UIPasteboard.general.string = FileLoader.tail(at: item.path, maxBytes: FileLoader.copyCap) ?? ""
                            }
                            .font(.system(size: 12, weight: .semibold))
                            .tint(T.ember)
                            Button("Copy path") {
                                UIPasteboard.general.string = item.path
                            }
                            .font(.system(size: 12, weight: .semibold))
                            .tint(T.ember)
                        }
                        Text("Open the file for a bounded Text/Hex view. Info no longer hex-dumps on this sheet (that jetsamed the Files tab).")
                            .font(T.tiny)
                            .foregroundColor(.white.opacity(0.35))
                    }
                }
                .padding(16)
            }
            .background(T.bg.ignoresSafeArea())
            .navigationTitle(item.name)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button(t("module.close")) { dismiss() }.tint(T.ember)
                }
            }
        }
    }
}
