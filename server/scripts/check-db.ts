import { initDatabase, pingDatabase } from '../db/repository.ts';

async function main() {
  const init = await initDatabase();
  const status = await pingDatabase();
  console.log(
    JSON.stringify(
      {
        initMode: init.mode,
        initConnected: init.connected,
        ...status,
      },
      null,
      2
    )
  );
  if (status.configured && !status.connected) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error('Supabase check failed:', (err as Error).message);
  process.exit(1);
});
