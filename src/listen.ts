import type { Server } from 'node:http';
import type { Express } from 'express';

/** Starts `app` on `port` (0 picks a free port) and resolves when it accepts connections. */
export function listen(app: Express, port: number): Promise<Server> {
  return new Promise((resolve, reject) => {
    const server = app.listen(port, error => (error ? reject(error) : resolve(server)));
  });
}
