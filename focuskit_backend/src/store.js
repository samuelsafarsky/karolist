import { JSONFilePreset } from 'lowdb/node';
import path from 'node:path';

const defaultData = {
  users: [],
  sessions: [],
  states: []
};

const dbPath = path.resolve(process.cwd(), 'data.json');
export const db = await JSONFilePreset(dbPath, defaultData);

export async function readDb() {
  await db.read();
  db.data ||= structuredClone(defaultData);
  return db.data;
}

export async function writeDb() {
  await db.write();
}
