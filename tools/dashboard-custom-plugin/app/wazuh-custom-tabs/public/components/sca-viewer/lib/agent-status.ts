/*
 * Agent states as the Wazuh API reports them, and the text shown when an agent has no SCA data because
 * it never reached the manager (the API answers "There is no database for agent N").
 */
export const NEVER_CONNECTED = 'never_connected';

const STATUS_TEXT: Record<string, string> = {
  never_connected: 'never connected',
  disconnected: 'disconnected',
  pending: 'pending',
};

/** The part added after the name of an agent in the selector; empty for an active agent. */
export const statusSuffix = (status?: string): string =>
  status && STATUS_TEXT[status] ? ` - ${STATUS_TEXT[status]}` : '';

const NO_DATABASE = /no database for agent/i;

/**
 * The message for a failed SCA read. An agent that never connected has no results database: say that
 * instead of the raw API error.
 */
export const scaErrorMessage = (raw: string, status?: string): string =>
  status === NEVER_CONNECTED || NO_DATABASE.test(raw)
    ? 'This agent has never connected to the manager, so there is no SCA data for it yet. ' +
      'Check that the agent is installed and reaches the manager; its results appear after its first scan.'
    : raw;
