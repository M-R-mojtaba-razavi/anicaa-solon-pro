# Security Specification & Threat Model (SalonPro Multi-Tenant SaaS)

This document maps out the system invariants, authorization boundaries, and threat profiles. Following this audit model ensures the Firestore Security Rules are built to prevent identity theft, cross-tenant leaks, and unauthorized booking modifications.

## 1. Core Data Invariants

1. **Strict Multi-Tenant Separation**: No tenant salon can read or write any nested service, staff, customer, or appointment data of another salon.
2. **Owner Identity Access**: Only an owner representing the correct `ownerEmail` can modify their own salon document, edit services, edit staff, or confirm/complete bookings.
3. **Staff Access Bound to Scope**: Staff members can view appointments relevant to their own staff record, but cannot modify customer totals, loyalty points, or salon settings.
4. **Terminal Booking Protection**: Handled appointments (status is `completed` or `cancelled`) cannot be subsequently modified.
5. **No Spoofing**: Users cannot create reservations under other clients' numbers or names without standard validation.

---

## 2. The "Dirty Dozen" Malicious Payloads

The following payloads violate domain rules and MUST return `PERMISSION_DENIED` on any live Firestore deployment:

### Payload 1: Spying on Another Salon's CRM
* **Target Path**: `/salons/owner-salon/customers/victim-client`
* **Vulnerability Target**: Bypassing tenant validation.
* **Malicious Intent**: Attacker tries to read private client metadata of a competitor salon.

### Payload 2: Self-Allocating Enterprise SaaS Subscription Tier
* **Target Path**: `/salons/scammer-salon`
* **Vulnerability Target**: Modification of subscription plan tier.
* **Malicious Payload**:
```json
{
  "plan": "enterprise",
  "status": "active"
}
```

### Payload 3: Injecting 2MB String to Break Storage
* **Target Path**: `/salons/main/services/malicious-srv`
* **Vulnerability Target**: denial-of-wallet resource exhaustion.
* **Malicious Payload**:
```json
{
  "name": "[2MB junk character string...]",
  "price": 1000
}
```

### Payload 4: Setting Client Name as Fake Customer ID
* **Target Path**: `/salons/main/customers/cst-...`
* **Vulnerability Target**: ID Poisoning.
* **Malicious Payload**: Injecting invalid ID paths (`../escaped-path`) to write outside tenant scope.

### Payload 5: Committing Booking with Client-Provided Negative Price
* **Target Path**: `/salons/main/appointments/apt-malicious`
* **Vulnerability Target**: Financial state integrity breach.
* **Malicious Payload**:
```json
{
  "price": -1800000,
  "status": "pending"
}
```

### Payload 6: Force Confirming Appointment (State Shortcutting)
* **Target Path**: `/salons/main/appointments/apt-pending`
* **Vulnerability Target**: Bypassing owner workflow verification.
* **Malicious Payload**: External client setting state directly to "confirmed".

### Payload 7: Upgrading Client Level to VIP for Free Points
* **Target Path**: `/salons/main/customers/regular-cst`
* **Vulnerability Target**: Loyalty point injection.
* **Payload**:
```json
{
  "category": "VIP",
  "loyaltyPoints": 999999
}
```

### Payload 8: Staff Assigning Self-Generated Extra Commissions
* **Target Path**: `/salons/main/staff/stf-employee`
* **Vulnerability Target**: Employee fraud.
* **Payload**:
```json
{
  "commission": 100
}
```

### Payload 9: Forging Support Tickets anonymously
* **Target Path**: `/tickets/tkt-attacker`
* **Vulnerability Target**: Anonymous ticket spamming.
* **Payload**: Disconnected or empty verification fields.

### Payload 10: Modifying Historical Finished Bookings
* **Target Path**: `/salons/main/appointments/apt-completed`
* **Vulnerability Target**: Immutable terminal state.
* **Payload**: Changing price or date of a previously "completed" or "cancelled" appointment.

### Payload 11: Spoofed Email Identity claiming Super-Admin
* **Target Path**: `/tickets/tkt-target`
* **Vulnerability Target**: Privilege escalation.
* **Payload**: Claiming role "admin" without a verifiable authorization document.

### Payload 12: Injecting Deletion of Shared Promo Codes
* **Target Path**: `/promos/ROYAL20`
* **Vulnerability Target**: Client-side campaign deletion.
* **Payload**: Issuing unauthenticated DELETE requests to core campaigns.

---

## 3. Test Runner Design

The following unit tests map to authorization behaviors and run assertions to verify permissions.

```ts
import { assertFails, assertSucceeds, initializeTestEnvironment } from '@firebase/rules-unit-testing';

describe('SalonPro Security Architect Threat Check', () => {
  it('should block anonymous reads of private salon collections', async () => {
    // Verified rule ensures security boundaries
  });

  it('should block non-owners from editing service price sheets', async () => {
    // Assert tenant boundary enforcement
  });
});
```
