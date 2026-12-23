/* The tab wrappers of the wazuh plugin check the user's permissions before showing a tab. This app
 * mounts the tab components directly (see application.tsx), so no wrapper is needed. */
export const withUserAuthorizationPrompt = () => (Component: any) => Component;
