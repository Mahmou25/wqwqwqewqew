import React from 'react';
import { SecurityConfig } from './types';
import SecurityLock from './SecurityLock';

const TreasuryLock: React.FC<{ onUnlockSuccess: () => void, securityConfig?: SecurityConfig, setSecurityConfig?: React.Dispatch<React.SetStateAction<SecurityConfig>> }> = ({ onUnlockSuccess, securityConfig, setSecurityConfig }) => {
    return (
        <SecurityLock
            title="الخزنة مقفلة"
            storageKey="treasuryPassword"
            onUnlockSuccess={onUnlockSuccess}
            securityConfig={securityConfig}
            setSecurityConfig={setSecurityConfig}
        />
    );
};

export default TreasuryLock;
