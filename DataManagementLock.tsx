import React from 'react';
import { SecurityConfig } from './types';
import SecurityLock from './SecurityLock';

const DataManagementLock: React.FC<{ onUnlockSuccess: () => void, securityConfig?: SecurityConfig, setSecurityConfig?: React.Dispatch<React.SetStateAction<SecurityConfig>> }> = ({ onUnlockSuccess, securityConfig, setSecurityConfig }) => {
    return (
        <SecurityLock
            title="إدارة البيانات مقفلة"
            storageKey="dataManagementPassword"
            onUnlockSuccess={onUnlockSuccess}
            securityConfig={securityConfig}
            setSecurityConfig={setSecurityConfig}
        />
    );
};

export default DataManagementLock;
