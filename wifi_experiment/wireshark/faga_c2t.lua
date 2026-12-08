-- Wireshark dissector for the FAGA-C2T networked experiment (UDP port 50000).
-- Install: copy this file into the Wireshark personal Lua plugins folder
-- (Help > About Wireshark > Folders > "Personal Lua Plugins"), then restart
-- Wireshark or press Ctrl+Shift+L.  Written December 2026.

local p = Proto("faga", "FAGA-C2T")
local names = {
  [0x01] = "M1 SD->LA", [0x02] = "M2 LA->SD", [0x03] = "M3 SD->LA",
  [0x04] = "GKD LA->group", [0x05] = "ACK SD->LA",
  [0x10] = "harness TIME_REQ", [0x11] = "harness TIME_RESP", [0x12] = "harness VERDICT",
  [0x13] = "harness GKD_START", [0x14] = "harness GKD_DONE",
}
local f_type = ProtoField.uint8("faga.type", "Message", base.HEX, names)
local f_ver  = ProtoField.uint8("faga.version", "Version", base.HEX)
local f_proto = ProtoField.bool("faga.protocol", "Protocol message (not harness)")
local f_id   = ProtoField.string("faga.id", "Identity")
local f_eps  = ProtoField.uint64("faga.epoch", "Epoch")
local f_k    = ProtoField.uint16("faga.k", "Group size k")
local f_len  = ProtoField.uint16("faga.len", "FAGA-C2T message length (bytes)")
p.fields = { f_type, f_ver, f_proto, f_id, f_eps, f_k, f_len }

local function id(tvb, off) return tvb(off, 16):stringz() end

function p.dissector(tvb, pinfo, tree)
  if tvb:len() < 2 then return end
  local t = tvb(0, 1):uint()
  pinfo.cols.protocol = "FAGA-C2T"
  local name = names[t] or string.format("unknown 0x%02x", t)
  pinfo.cols.info = string.format("%s (%d B)", name, tvb:len())
  local st = tree:add(p, tvb(), "FAGA-C2T, " .. name)
  st:add(f_type, tvb(0, 1)); st:add(f_ver, tvb(1, 1))
  st:add(f_proto, t < 0x10)
  st:add(f_len, tvb:len())
  if (t == 0x01 or t == 0x03 or t == 0x05 or t == 0x13) and tvb:len() >= 18 then
    st:add(f_id, tvb(2, 16), id(tvb, 2))
  elseif t == 0x02 and tvb:len() >= 18 then
    st:add(f_id, tvb(2, 16), id(tvb, 2))
  elseif t == 0x04 and tvb:len() >= 42 then
    st:add(f_id, tvb(2, 16), id(tvb, 2))
    st:add(f_eps, tvb(18, 8))
    st:add(f_k, (tvb:len() - 42) / 76)
  end
end

DissectorTable.get("udp.port"):add(50000, p)
