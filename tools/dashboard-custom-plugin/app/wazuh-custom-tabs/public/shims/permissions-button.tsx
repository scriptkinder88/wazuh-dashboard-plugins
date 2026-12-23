/*
 * Replaces the wazuh plugin's WzButtonPermissions. The wazuh plugin greys a button out when the
 * logged-in user lacks a role permission. Here the button is always enabled: the Wazuh Server API
 * still enforces the role, so a user without the permission gets the API's error, not a change.
 */
import React from 'react';
import {
  EuiSwitch,
  EuiButton,
  EuiButtonEmpty,
  EuiButtonIcon,
  EuiLink,
  EuiToolTip,
} from '@elastic/eui';

export const WzButtonPermissions = ({
  buttonType = 'default',
  // accepted for compatibility with the wazuh plugin's component, not used here
  permissions: _permissions,
  administrator: _administrator,
  tooltip,
  ...rest
}: any) => {
  const Button =
    buttonType === 'empty'
      ? EuiButtonEmpty
      : buttonType === 'icon'
      ? EuiButtonIcon
      : buttonType === 'link'
      ? EuiLink
      : buttonType === 'switch'
      ? EuiSwitch
      : EuiButton;
  const button = <Button {...rest} />;
  const text = tooltip?.content || tooltip;
  return text && typeof text !== 'object' ? (
    <EuiToolTip content={text}>{button}</EuiToolTip>
  ) : (
    button
  );
};
