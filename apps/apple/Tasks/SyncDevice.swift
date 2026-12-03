import Foundation
import Snailfish

/// One device of the task app: the app database, the engine and the
/// delivery loop of DESIGN.md "App integration". It follows `Device` in
/// demo/src/snailfish_demo/app.py.
///
/// The layout of the data directory:
///
/// - `app.sqlite3`: the tasks, the app outbox and the applied position.
/// - `engine/`: the engine state. Excluded from backups, so a state file
///   never arrives on a device without its keys (T14).
/// - `space.json`: the space reference, after sync is on. Excluded from
///   backups for the same reason. A restored device opens with sync off and
///   keeps its tasks.
/// - `measure.jsonl`: the sync delay log (`Measurements`), unless the
///   caller puts the log in another place.
/// - `engine-old/` and `rejoined`: the old engine state and the commit point
///   of the new engine during a fork repair ([FRK-6], [FRK-7]).
///
/// The keys are in the key store, never in this directory.
actor SyncDevice {
    let root: URL
    let keyStore: KeyStore
    /// Deletes the key item of a space. The binding `KeyStore` has no
    /// delete, so the owner of the store passes it.
    let deleteKeys: (String) throws -> Void
    let store: TaskStore
    let measurements: Measurements
    private(set) var space: SpaceRef?
    private(set) var engine: Engine?
    /// The change IDs that the engine refused, for the user ([DLV-5]).
    private(set) var refused: [Data] = []
    private(set) var repairs: [Repair] = []

    nonisolated var engineDir: URL { root.appendingPathComponent("engine", isDirectory: true) }
    private nonisolated var spaceFile: URL { root.appendingPathComponent("space.json") }
    /// Exists from the start of a full recovery until the verified log holds
    /// the grant of this device. The engine keeps the recovery key in memory
    /// only, so after a restart the user starts the recovery again.
    private nonisolated var recoveringFile: URL { root.appendingPathComponent("recovering") }
    /// The engine state before an enrollment again ([FRK-6]). It stays until
    /// the app outbox holds each own change that only it holds ([FRK-7]),
    /// because a delete before that point loses these changes (model finding
    /// F1).
    nonisolated var oldEngineDir: URL { root.appendingPathComponent("engine-old", isDirectory: true) }
    /// Exists after the enrollment again wrote the new engine state, until
    /// the old state is gone. `Engine.open` makes a new state file in an
    /// empty directory, so the app opens `engine/` only after this commit
    /// point.
    private nonisolated var rejoinedFile: URL { root.appendingPathComponent("rejoined") }
    private nonisolated var rejoining: Bool { FileManager.default.fileExists(atPath: oldEngineDir.path) }
    /// The number of own changes that the last fork recovery put in the app
    /// outbox ([FRK-8]).
    private(set) var recovered: Int?
    /// True after startup deleted the sync state of release 0.2 (protocol
    /// level 1). The 0.3 engine refuses it, and the user turns on sync again
    /// (S1) or joins from another device ([FRK-6]).
    private(set) var level1Removed = false

    init(
        root: URL, keyStore: KeyStore, deleteKeys: @escaping (String) throws -> Void,
        measurements: Measurements? = nil
    ) throws {
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        self.root = root
        self.keyStore = keyStore
        self.deleteKeys = deleteKeys
        let db = try AppDatabase(path: root.appendingPathComponent("app.sqlite3").path)
        store = TaskStore(db: db, deviceID: try Self.localID(root))
        self.measurements = measurements ?? Measurements(file: root.appendingPathComponent("measure.jsonl"))
        if let data = try? Data(contentsOf: root.appendingPathComponent("space.json")) {
            let sp = try JSONDecoder().decode(SpaceFile.self, from: data).ref
            // A file of an earlier build, or of a crash before the exclusion.
            try Self.excludeFromBackup(spaceFile)
            space = sp
            if !rejoining || FileManager.default.fileExists(atPath: rejoinedFile.path) {
                do {
                    let e = try Engine.open(dataDir: engineDir.path, space: sp, keyStore: keyStore)
                    engine = e
                    store.deviceID = try e.deviceId()
                } catch SnailfishError.RecreateRequired {
                    // docs/designs/pq-signatures.md "Rollout": the engine does
                    // not convert a state file or key item of release 0.2.
                    // The app keeps its tasks, and the next `turnOnSync`
                    // writes their outbox rows again.
                    try removeSyncState(account: sp.logId)
                    level1Removed = true
                }
            }
        }
        try excludeEngineFromBackup()
        // [DLV-2]: give the outbox rows to the engine at every startup.
        flushOutbox()
    }

    /// The device ID of the stamps before sync: random, kept in a file.
    private static func localID(_ root: URL) throws -> String {
        let f = root.appendingPathComponent("local-id")
        if let s = try? String(contentsOf: f, encoding: .utf8) { return s }
        var b = [UInt8](repeating: 0, count: 16)
        guard SecRandomCopyBytes(kSecRandomDefault, b.count, &b) == errSecSuccess else {
            throw CocoaError(.fileWriteUnknown)
        }
        let s = "local_" + b.map { String(format: "%02x", $0) }.joined()
        try s.write(to: f, atomically: true, encoding: .utf8)
        return s
    }

    private func excludeEngineFromBackup() throws {
        try FileManager.default.createDirectory(at: engineDir, withIntermediateDirectories: true)
        try Self.excludeFromBackup(engineDir)
    }

    private static func excludeFromBackup(_ url: URL) throws {
        var url = url
        var v = URLResourceValues()
        v.isExcludedFromBackup = true
        try url.setResourceValues(v)
    }

    var syncOn: Bool { engine != nil }

    /// True after `prepareRejoin` until the enrollment again writes the new
    /// engine state. Sync is off, and the user joins again from the source.
    var rejoinWaits: Bool { engine == nil && rejoining }

    /// True while the old engine state waits for the fork recovery of a
    /// sync ([FRK-7]).
    var forkRecoveryWaits: Bool { rejoining }

    func tasks() throws -> [TaskItem] { try store.tasks() }

    /// Apply an edit and write its outbox row in one transaction, then give
    /// the outbox to the engine ([DLV-2]).
    func edit(task: String, field: String, value: JSONValue) throws {
        // With no engine, an edit gets no outbox row. An enrollment again
        // writes no [MRG-5] rows, so the edit would never reach the space.
        if rejoinWaits { throw SetupError.message("join again from the source device first") }
        let cid = try engine?.newChangeId()
        try store.edit(task: task, field: field, value: value, changeID: cid)
        if let cid { measurements.edit(changeID: cid) }
        flushOutbox()
    }

    /// The last error of a flush outside a sync, for the UI.
    private(set) var flushError: String?

    /// `flushOutboxNow` after an edit or at startup. The rows stay in the app
    /// outbox on an error, and the next flush gives them to the engine
    /// again. A new device cannot encrypt until its first sync opens the app
    /// key from its grant ([ENR-9]), so an error here is expected then.
    private func flushOutbox() {
        do {
            try flushOutboxNow()
            flushError = nil
        } catch {
            flushError = "\(error)"
        }
    }

    /// Give the outbox rows to the engine, in batches of 500 ([DLV-4]). A
    /// refused change is reverted: the app removes its row ([DLV-5]).
    private func flushOutboxNow() throws {
        guard let engine else { return }
        let rows = try store.outboxRows()
        for i in stride(from: 0, to: rows.count, by: Int(batchSize)) {
            let result = try engine.enqueueMany(rows: Array(rows[i..<min(i + Int(batchSize), rows.count)]))
            for cid in result.refused {
                try store.db.transaction { try store.db.query("DELETE FROM outbox WHERE change_id = ?", [.blob(cid)]) }
                refused.append(cid)
            }
        }
    }

    /// Exchange with the relay, then pull. Returns the engine status.
    /// True while `sync` waits for the relay. The actor can run other calls
    /// then.
    private var syncing = false
    /// True if the relay answered a request of the last sync with a 5xx
    /// status. The engine reports a 5xx and `unknown_device` (403) with one
    /// status, `paused: relay unavailable`.
    private var serverError = false

    func sync(_ transport: Transport, background: Bool = false) async throws -> Status {
        guard let engine else { throw SetupError.syncOff }
        syncing = true
        defer { syncing = false }
        serverError = false
        let exchange = try engine.startSync()
        while let req = try exchange.nextRequest() {
            let (status, headers, body) = try await transport.send(req)
            if status >= 500 { serverError = true }
            try exchange.handleResponse(status: status, headers: headers, body: body)
        }
        repairs = try engine.takeRepairs()
        if rejoining {
            // [FRK-7]: the first exchange of the new engine opens its app
            // key at the checkpoint. No pull comes before the outbox holds
            // the own changes of the old state, because the pull raises
            // ResetRequired and the reset applies only the outbox rows.
            let st = try engine.status()
            guard st == .ok else { return st }
            try recoverFork(engine)
        }
        try pull(background: background)
        try flushOutboxNow()
        flushError = nil
        try checkSnapshots()
        if try engine.snapshotDue() {
            try writeSnapshot()
        }
        return try engine.status()
    }

    /// Check each new snapshot with `canImport`, and accept it ([CMP-5]).
    func checkSnapshots() throws {
        guard let engine else { return }
        for snap in try engine.uncheckedSnapshots() {
            try engine.acceptSnapshot(position: snap.position, ok: TaskStore.canImport(snap.stateBytes))
        }
    }

    /// Write a snapshot of the state at the applied position, only with an
    /// empty app outbox ([CMP-3]). Returns true if it wrote one.
    @discardableResult
    func writeSnapshot() throws -> Bool {
        guard let engine else { return false }
        var taken: (Applied, Data)?
        try store.db.transaction {
            guard try store.db.query("SELECT 1 FROM outbox LIMIT 1").isEmpty,
                let at = try store.applied(), at.position > 0
            else { return }
            taken = (at, try store.exportState())
        }
        guard let (at, state) = taken else { return false }
        // False for a state over the relay limit: the engine reports `degraded`.
        return try engine.writeSnapshot(applied: at, state: state)
    }

    /// Apply the changes after the applied position ([DLV-10], [DLV-11]).
    /// Each batch is one durable transaction, and the position check is
    /// inside it, so a crash between batches applies no change twice.
    @discardableResult
    func pull(background: Bool = false) throws -> Int {
        guard let engine else { return 0 }
        var applied = 0
        while true {
            let at = try store.applied() ?? engine.genesisBase()
            let batch: [Change]
            do {
                batch = try engine.changesAfter(applied: at, maxChanges: batchSize)
            } catch SnailfishError.ResetRequired {
                try reset()
                continue
            }
            if batch.isEmpty { return applied }
            var arrived: [(Data, Int64)] = []
            try store.db.transaction {
                // Read inside the transaction, so a crash between batches
                // applies no change twice.
                var pos = try store.applied()?.position ?? 0
                for c in batch {
                    if c.position <= pos { continue }
                    let own = try store.db.query("SELECT 1 FROM outbox WHERE change_id = ?", [.blob(c.changeId)])
                    if !own.isEmpty {
                        try store.db.query("DELETE FROM outbox WHERE change_id = ?", [.blob(c.changeId)])
                    } else {
                        let ch = try TaskChange.decode(c.changeBytes)
                        try store.observe(ch.stamp)
                        try store.merge(ch)
                        arrived.append((c.changeId, ch.stamp.wall))
                        applied += 1
                    }
                    try store.db.query(
                        "INSERT INTO applied (id, position, digest) VALUES (1, ?, ?) "
                            + "ON CONFLICT (id) DO UPDATE SET position = excluded.position, digest = excluded.digest",
                        [.int(Int64(c.position)), .blob(c.digest)])
                    pos = c.position
                }
            }
            for (cid, wall) in arrived {
                measurements.arrival(changeID: cid, editWallMs: wall, background: background)
            }
        }
    }

    /// `ResetRequired` (DESIGN.md "Log compaction", [DLV-12]): delete the
    /// synced data and import the usable snapshot, if any. Then apply each
    /// outbox row again, unless the snapshot already holds its edit
    /// ([CMP-14]). The next pull starts after the state position.
    private func reset() throws {
        guard let engine else { return }
        let snap = try engine.usableSnapshot()
        try store.db.transaction {
            try store.db.exec("DELETE FROM fields; DELETE FROM applied;")
            if let snap {
                try store.importState(snap.stateBytes)
                try store.db.query(
                    "INSERT INTO applied (id, position, digest) VALUES (1, ?, ?)",
                    [.int(Int64(snap.statePosition)), .blob(snap.stateDigest)])
            }
            for r in try store.outboxRows() {
                if try engine.isCovered(changeId: r.changeId) {
                    try store.db.query("DELETE FROM outbox WHERE change_id = ?", [.blob(r.changeId)])
                } else {
                    try store.merge(try TaskChange.decode(r.changeBytes))
                }
            }
        }
    }

    func statusText() throws -> String {
        guard let engine else {
            if rejoinWaits { return "stopped: fork (join again from the source)" }
            if level1Removed { return "sync off: the sync data of release 0.2 was deleted. Turn on sync, or join from another device" }
            return "sync off"
        }
        let s = try engine.status()
        var text = Snailfish.statusText(status: s)
        switch s {
        case .degraded(let cause), .fork(let cause), .setupFailed(let cause):
            text += ": \(cause)"
        default:
            break
        }
        // Edits that the engine did not take yet, for example on a new
        // device before its first sync.
        if let flushError { text += " (edits wait: \(flushError))" }
        return text
    }

    // MARK: Setup

    /// Turn on sync on the first device (S1). The engine writes its state
    /// and the keys. The app then writes an outbox row for each field that
    /// exists, in one transaction ([MRG-5]), and the next sync creates the
    /// space on the relay.
    func turnOnSync(space sp: SpaceRef, keys: DeviceKeys, envelopes: [String], setupToken: String) throws {
        try clearUncommitted()
        try installSetup(
            dataDir: engineDir.path, space: sp, keys: keys, envelopes: envelopes, setupToken: setupToken,
            keyStore: keyStore)
        try openEngine(sp) { e in
            try store.db.transaction {
                // Rows of an earlier space that the relay refused to create.
                try store.db.exec("DELETE FROM outbox; DELETE FROM applied;")
                try store.outboxEveryField { try e.newChangeId() }
            }
        }
        flushOutbox()
    }

    /// Finish the enrollment of a new device (S2). The engine state comes
    /// first, so no stored keys exist without the checkpoint ([ENR-9]).
    /// The tasks of the device before sync get outbox rows ([MRG-5]). The
    /// engine takes them after the first sync opens the app key.
    func finishJoin(space sp: SpaceRef, keys: DeviceKeys, joined: Joined) throws {
        try clearUncommitted()
        try installEnrollment(dataDir: engineDir.path, space: sp, keys: keys, joined: joined, keyStore: keyStore)
        try openEngine(sp) { e in
            try store.db.transaction {
                try store.db.exec("DELETE FROM outbox; DELETE FROM applied;")
                try store.outboxEveryField { try e.newChangeId() }
            }
        }
    }

    /// Recover a space onto this device with the paper recovery key (S5,
    /// PROTOCOL.md 13.4). The engine keeps the key in memory until the
    /// verified log holds the grant of this device. The tasks of the device
    /// before sync get outbox rows ([MRG-5]), and the engine takes them after
    /// the grant opens the app key.
    func recover(space sp: SpaceRef, keys: DeviceKeys, recoveryKey: String, name: String) throws {
        try clearUncommitted()
        try Data().write(to: recoveringFile, options: .atomic)
        let dir = engineDir.path
        let ks = keyStore
        try openEngine(sp, open: {
            try Engine.openRecovery(
                dataDir: dir, space: sp, keys: keys, recoveryKey: recoveryKey, name: name, keyStore: ks)
        }) { e in
            try store.db.transaction {
                try store.db.exec("DELETE FROM outbox; DELETE FROM applied;")
                try store.outboxEveryField { try e.newChangeId() }
            }
        }
    }

    /// True while a full recovery has not granted this device. After a
    /// restart, the engine has no recovery key, so the app offers to start
    /// the recovery again.
    func recoveryWaits() throws -> Bool {
        guard FileManager.default.fileExists(atPath: recoveringFile.path) else { return false }
        if let engine, try engine.activeDevices().contains(where: \.thisDevice) {
            try FileManager.default.removeItem(at: recoveringFile)
            return false
        }
        return true
    }

    /// Drop a full recovery that did not finish, so the user can start it
    /// again. The relay can hold the grant of this device with no answer on
    /// this device, for example after a crash during a sync. The keys of a
    /// granted device must stay, so a sync comes first. A failed sync or a
    /// relay error answer throws and drops nothing, because then the relay
    /// did not say that it does not know this device.
    ///
    /// - Returns: False if the sync found the grant. The recovery is then
    ///   complete.
    func abandonRecovery(_ transport: Transport) async throws -> Bool {
        _ = try await sync(transport)
        guard try recoveryWaits() else { return false }
        if serverError { throw SetupError.message("the relay answered with an error: try again later") }
        try leaveFailedSetup()
        try? FileManager.default.removeItem(at: recoveringFile)
        return true
    }

    // MARK: Removal (S4, PROTOCOL.md 13.2) and key replacement (13.3)

    func activeDevices() throws -> [ActiveDevice] {
        guard let engine else { throw SetupError.syncOff }
        return try engine.activeDevices()
    }

    /// Remove the devices after the user confirmed the devices that stay.
    /// The next sync signs the epoch record and rotates the key.
    func removeDevices(_ ids: [String]) throws {
        guard let engine else { throw SetupError.syncOff }
        try engine.removeDevices(removed: ids)
    }

    /// The devices of a removal that waits for a new confirmation ([LOG-7]).
    func removalToConfirm() throws -> [String]? {
        try engine?.removalToConfirm()
    }

    /// True while a removal or a rotation waits for the verified log.
    func removalPending() throws -> Bool {
        try engine?.removalPending() ?? false
    }

    /// True if the recovery record got `stale_base`, so the replacement
    /// needs the current recovery key again (13.3 step 6).
    func recoveryKeyNeeded() throws -> Bool {
        try engine?.recoveryKeyNeeded() ?? false
    }

    /// Replace the recovery key after the user typed the new key back.
    func replaceRecoveryKey(current: String, new: String) throws {
        guard let engine else { throw SetupError.syncOff }
        try engine.replaceRecoveryKey(current: current, new: new)
    }

    /// Delete the engine state of a setup or a join that stopped before it
    /// wrote `space.json`, so the next install starts in an empty directory.
    /// The key item of that attempt stays, because no file names its space.
    private func clearUncommitted() throws {
        guard !FileManager.default.fileExists(atPath: spaceFile.path) else { return }
        try FileManager.default.removeItem(at: engineDir)
        try excludeEngineFromBackup()
    }

    /// Open the engine, run `prepare`, then write `space.json`. The file is
    /// the commit point: a crash before it leaves sync off, so the [MRG-5]
    /// rows of `prepare` exist whenever sync is on.
    private func openEngine(
        _ sp: SpaceRef, open: (() throws -> Engine)? = nil, prepare: (Engine) throws -> Void
    ) throws {
        let e = try open?() ?? Engine.open(dataDir: engineDir.path, space: sp, keyStore: keyStore)
        try prepare(e)
        try JSONEncoder().encode(SpaceFile(sp)).write(to: spaceFile, options: .atomic)
        // The atomic write makes a new file, so set the exclusion each time.
        try Self.excludeFromBackup(spaceFile)
        space = sp
        engine = e
        store.deviceID = try e.deviceId()
    }

    /// Leave a space that the relay refused to create (`stopped: setup
    /// failed`). The relay holds no record of it, so the app deletes the
    /// engine state and the user turns on sync again. The app keeps its
    /// tasks, and the next `turnOnSync` writes their outbox rows again.
    func leaveFailedSetup() throws {
        // A sync holds the engine, so its directory and lock stay in use.
        guard !syncing else { throw SetupError.message("a sync is running: try again") }
        let account = space?.logId
        engine = nil
        space = nil
        try removeSyncState(account: account)
    }

    /// Delete `space.json`, the engine state and the key item of `account`.
    /// `space.json` goes first and the keys last: a failure part way must
    /// not leave a `space.json` with no keys.
    private func removeSyncState(account: String?) throws {
        do {
            try FileManager.default.removeItem(at: spaceFile)
        } catch let e as CocoaError where e.code == .fileNoSuchFile {}
        do {
            try FileManager.default.removeItem(at: engineDir)
        } catch let e as CocoaError where e.code == .fileNoSuchFile {}
        try excludeEngineFromBackup()
        if let account { try deleteKeys(account) }
    }
}

// MARK: Fork repair (DESIGN.md "Fork repair", PROTOCOL.md 10.12, 10.13)

extension SyncDevice {
    /// [FRK-4], [LOG-13]: delete the space on the relay. The sync comes
    /// first, because the statement names the verified head. Each device
    /// keeps its data. Returns `.deleted` on success. It follows
    /// `delete_space` in demo/src/snailfish_demo/app.py.
    func deleteSpace(_ transport: Transport) async throws -> Status {
        guard let engine else { throw SetupError.syncOff }
        _ = try await sync(transport)
        let (status, headers, body) = try await transport.send(try engine.deleteRequest())
        try engine.handleDeleteResponse(status: status, headers: headers, body: body)
        return try engine.status()
    }

    /// [FRK-5]: import the verified log into `target` with the setup token
    /// of a sign-in with the device keys of the engine (PROTOCOL.md 10.13).
    /// The device then uses `target`.
    func importSpace(target: SpaceRef, setupToken: String, transport: Transport) async throws {
        guard let space else { throw SetupError.syncOff }
        try await runImport(target: target, setupToken: setupToken, transport: transport)
        guard target != space else { return }
        // Another relay or tenant: the engine signs for its space reference.
        // The old engine must close first, because it holds the directory
        // lock.
        engine = nil
        try openEngine(target) { _ in }
    }

    private func runImport(target: SpaceRef, setupToken: String, transport: Transport) async throws {
        guard let engine else { throw SetupError.syncOff }
        let imp = try engine.importSpace(target: target, setupToken: setupToken)
        while let req = try imp.nextRequest() {
            let (status, headers, body) = try await transport.send(req)
            try imp.handleResponse(status: status, headers: headers, body: body)
        }
        guard try imp.finished() else { throw SetupError.message("the import ended before the relay made the space") }
    }

    /// [FRK-6]: keep the old keys and the old engine state before this
    /// device enrolls again. The enrollment writes new keys and a new state.
    /// The app database stays. After an earlier attempt that did not finish,
    /// the old state is in place already, and the key item can hold the keys
    /// of that attempt, so the keys are not copied again.
    func prepareRejoin() throws {
        guard let space else { throw SetupError.syncOff }
        guard !syncing else { throw SetupError.message("a sync is running: try again") }
        if !rejoining { try keepOldKeys(keyStore: keyStore, logId: space.logId) }
        // The engine holds the directory lock and the state file.
        engine = nil
        let fm = FileManager.default
        do {
            try fm.removeItem(at: rejoinedFile)
        } catch let e as CocoaError where e.code == .fileNoSuchFile {}
        if !rejoining {
            try fm.moveItem(at: engineDir, to: oldEngineDir)
        } else {
            try fm.removeItem(at: engineDir)
        }
        try excludeEngineFromBackup()
    }

    /// [FRK-6]: finish the enrollment again. Unlike `finishJoin`, the app
    /// keeps its database: the outbox and the applied position. The next
    /// pull then raises ResetRequired, and the reset applies each outbox row
    /// again ([FRK-8]).
    func finishRejoin(space sp: SpaceRef, keys: DeviceKeys, joined: Joined) throws {
        guard rejoining else { throw SetupError.message("no old engine state: start the enrollment again") }
        try installEnrollment(dataDir: engineDir.path, space: sp, keys: keys, joined: joined, keyStore: keyStore)
        try openEngine(sp) { _ in }
        try Data().write(to: rejoinedFile, options: .atomic)
    }

    /// [FRK-7], [FRK-8]: write an outbox row with the old change ID for each
    /// own change that only the old state holds, in one transaction. The old
    /// state goes only after the commit. A crash before that point runs the
    /// comparison again with the same result. It follows `recover_fork` in
    /// demo/src/snailfish_demo/app.py.
    private func recoverFork(_ engine: Engine) throws {
        guard let space else { return }
        let rows = try Self.forkChanges(engine, oldDir: oldEngineDir, space: space, keyStore: keyStore)
        try store.db.transaction {
            for r in rows { try store.addOutboxIfAbsent(r.changeId, r.changeBytes) }
        }
        try FileManager.default.removeItem(at: oldEngineDir)
        try? FileManager.default.removeItem(at: rejoinedFile)
        try deleteKeys(space.logId + ".old")
        recovered = rows.count
    }

    /// The old engine is closed when this function returns, so its directory
    /// lock is free before the delete.
    private static func forkChanges(
        _ engine: Engine, oldDir: URL, space: SpaceRef, keyStore: KeyStore
    ) throws -> [OutboxRow] {
        let old = try Engine.openOld(dataDir: oldDir.path, space: space, keyStore: keyStore)
        return try engine.forkChanges(old: old)
    }
}

enum SetupError: Error, CustomStringConvertible {
    case syncOff
    case cancelled
    case spaceExists
    case message(String)

    var description: String {
        switch self {
        case .syncOff: return "sync is off"
        case .cancelled: return "cancelled"
        case .spaceExists:
            return "your account already has a space of this app: recover it with your recovery key"
        case .message(let m): return m
        }
    }
}

/// The JSON form of `space.json`, with the field names of the demo.
struct SpaceFile: Codable {
    var relay_url: String
    var tenant: String
    var log_id: String
    var app_id: String

    init(_ s: SpaceRef) {
        relay_url = s.relayUrl
        tenant = s.tenant
        log_id = s.logId
        app_id = s.appId
    }

    var ref: SpaceRef { SpaceRef(relayUrl: relay_url, tenant: tenant, logId: log_id, appId: app_id) }
}
