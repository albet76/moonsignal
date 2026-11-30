///|
pub(open) trait Store {
  fn load(Self, String) -> Session raise @crypto.SignalError
  fn save(Self, String, Session) -> Unit raise @crypto.SignalError
}

///|
pub struct MemoryStore {
  priv sessions : Map[String, Session]
}

///|
pub fn MemoryStore::new() -> MemoryStore {
  { sessions: {}, }
}

///|
pub fn MemoryStore::load(
  self : MemoryStore,
  peer : String,
) -> Session raise @crypto.SignalError {
  guard self.sessions.get(peer) is Some(session) else {
    raise @crypto.SessionNotFound(peer)
  }
  session
}

///|
pub fn MemoryStore::save(
  self : MemoryStore,
  peer : String,
  session : Session,
) -> Unit {
  self.sessions[peer] = session
}

///|
pub impl Store for MemoryStore with fn load(self, peer) {
  MemoryStore::load(self, peer)
}

///|
pub impl Store for MemoryStore with fn save(self, peer, session) {
  MemoryStore::save(self, peer, session)
}
