import React from 'react';
import { ApplicationShell, ApplicationShellProps } from './ApplicationShell';

export type LayoutProps = ApplicationShellProps;

export const Layout: React.FC<LayoutProps> = (props) => {
  return <ApplicationShell {...props} />;
};

export default Layout;
