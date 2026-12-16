import type { ProtectedEntityRecord } from '../../src/types/index.js';

let seq = 0;

/** readRecordsNirvana row in the HAR's shape (browse_to_the_device #129). */
export function pe(name: string, over: Partial<ProtectedEntityRecord['specifics']> & { id?: string } = {}): ProtectedEntityRecord {
  seq++;
  const id = over.id ?? `a${String(seq).padStart(23, '0')}`;
  const { id: _omit, ...spec } = over;
  void _omit;
  return {
    _id: id,
    name,
    upperName: name.toUpperCase(),
    type: 260,
    path: '/root/group/',
    specifics: {
      endpointId: `e${id.slice(1)}`,
      fqdn: `${name.toLowerCase()}.corp.example`,
      ip: `10.0.0.${seq % 250}`,
      operatingSystemVersion: 'Windows 10 Enterprise',
      isOnline: true,
      lastSync: '2025-07-24T13:14:52',
      powerState: 512,
      hasRemoteAccess: true,
      isManaged: true,
      ...spec,
    },
  } as ProtectedEntityRecord;
}
