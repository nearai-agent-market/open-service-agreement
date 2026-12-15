# Flows

Four examples of an agreement under OSA 0.1, from the smallest to the largest. Each one shows who sends which document and what the registry does with it.

In all four, the registry is also the product where the two parties meet. It builds the Terms from what they agreed, holds the client's money in escrow and pays the provider. OSA does not ask for this. The parts that are not OSA are marked "outside OSA".

All times are written in UTC. In flows 1 and 3, `term.timezone` is `Europe/Kyiv`, as in the example records. In flows 2 and 4 it is `UTC`. No clock changes in the weeks of these flows, so each day has 24 hours. Amounts are in USDC with 6 decimals, so `"15000000"` is 15 USDC.

In each flow the provider registers an `open` event before the charges for the work, and each Charge names its `open` event by `event_hash`. The registration of each record names the registration of the record before it, so the records of an agreement make one chain. When a deadline passes with no answer, the registry registers its own record. See sections 3.3, 7.4 and 7.5 of the [specification](../spec/osa-0.1.md).

- [1. One job](#1-one-job)
- [2. A weekly job](#2-a-weekly-job)
- [3. A disputed job](#3-a-disputed-job)
- [4. Pay per request with a weekly statement](#4-pay-per-request-with-a-weekly-statement)

## 1. One job

A client orders one audit of a site at a fixed price of 15 USDC. The provider delivers on time and the client accepts.

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant R as Registry
    participant P as Provider
    Note over C,P: Outside OSA - the parties agree on the work, 15 USDC and 2 days
    R->>C: Terms v1 to sign, and the brief
    R->>P: Terms v1 to sign, and the brief
    C->>R: client signature
    P->>R: provider signature
    Note over R: registers the Terms, Mon 07:50:03
    P->>R: Event open
    Note over R: registers the Event, Mon 08:06:01<br/>delivery is due before Wed 08:06:01<br/>outside OSA - locks 15 USDC in escrow
    P->>R: Charge of 15 USDC with delivery_hash
    Note over R: registers the Charge, Tue 13:40:05<br/>the client can answer before Fri 13:40:05
    R->>C: Charge and the delivery for review
    C->>R: Event accept
    Note over R: registers the Event, Wed 07:15:02<br/>outside OSA - pays 15 USDC to the provider
```

| Step | Document | Signed by | Points to |
|---|---|---|---|
| 3, 4 | Terms v1 | client and provider | the brief, by `brief_hash` |
| 5 | Event `open` | provider | the Terms, by `terms_hash` |
| 6 | Charge | provider | the Terms, the `open` event by `event_hash`, the delivery by `delivery_hash` |
| 8 | Event `accept` | client | the Terms, the Charge by `charge_hash` |

The four records make one chain: the registration of the Terms names no record, and each later registration names the registration before it in `previous_hash`. The records of this flow, with real hashes and signatures, are in [`examples/single-job`](../examples/single-job).

If the client does not answer before Friday 13:40:05, step 8 does not occur. The registry registers its own Event `silence` at that moment. It points to the Charge by `charge_hash`, and the charge is accepted because `on_silence` is `accept`. The records of that case are in [`examples/silent-acceptance`](../examples/silent-acceptance).

| Record | Document | Signed by | Registered |
|---|---|---|---|
| 1 | Terms v1 | client and provider | Mon 07:50:03 |
| 2 | Event `open` | provider | Mon 08:06:01 |
| 3 | Charge | provider | Tue 13:40:05 |
| 4 | Event `silence` | registry | Fri 13:40:05 |

The column Record is the position of the record, counted along the chain from the first record. It is not a member of the record.

## 2. A weekly job

A client orders one article each Monday for four weeks, at 20 USDC an article. The two parties sign the Terms one time. After that, the same three documents repeat each Monday.

The part of the Terms that makes this a weekly job:

```json
{
  "rates": [
    {
      "service": "article",
      "unit": "article",
      "fixed_price": "20000000",
      "schedule_rrule": "FREQ=WEEKLY;BYDAY=MO",
      "delivery_period": { "unit": "day", "count": 2 },
      "settle": {
        "mode": "acceptance",
        "acceptance_period": { "unit": "day", "count": 3 },
        "on_silence": "accept"
      }
    }
  ],
  "limits": { "total_cap": "80000000" },
  "term": {
    "starts_at": "2027-02-01T09:00:00Z",
    "ends_at": "2027-03-01T09:00:00Z",
    "timezone": "UTC",
    "notice_period": { "unit": "day", "count": 7 },
    "dormancy_period": { "unit": "day", "count": 14 }
  }
}
```

The schedule gives four Mondays: 1, 8, 15 and 22 February at 09:00. Monday 1 March at 09:00 is the end of the term and is not a unit.

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant R as Registry
    participant P as Provider
    Note over C,P: Outside OSA - the parties agree on one article each Monday at 20 USDC
    R->>C: Terms v1 to sign, and the brief
    R->>P: Terms v1 to sign, and the brief
    C->>R: client signature
    P->>R: provider signature
    Note over R: registers the Terms, Thu 28 Jan
    loop Each Monday, 4 times
        P->>R: Event open with scheduled_at of this Monday
        Note over R: registers the Event<br/>delivery is due before Wed 09:00<br/>outside OSA - locks 20 USDC in escrow
        P->>R: Charge of 20 USDC with event_hash of the open, and delivery_hash
        Note over R: registers the Charge<br/>the client can answer for 3 days
        R->>C: Charge and the article for review
        alt the client answers in time
            C->>R: Event accept
            Note over R: registers the Event
        else the client does not answer
            Note over R: registers its own Event silence<br/>on_silence is accept
        end
        Note over R: outside OSA - pays 20 USDC to the provider
    end
    Note over C,P: Mon 1 Mar 09:00 - the term ends, no document is necessary
```

| Round | Scheduled unit | Charge registered | Accepted | Charged so far |
|---|---|---|---|---|
| 1 | Mon 1 Feb, 09:00 | Tue 2 Feb, 15:12:40 | Wed 3 Feb, 08:30:11, by an `accept` event | 20 of 80 USDC |
| 2 | Mon 8 Feb, 09:00 | Tue 9 Feb, 11:45:20 | Tue 9 Feb, 16:02:35, by an `accept` event | 40 of 80 USDC |
| 3 | Mon 15 Feb, 09:00 | Wed 17 Feb, 08:10:09 | Sat 20 Feb, 08:10:09, by a `silence` record of the registry | 60 of 80 USDC |
| 4 | Mon 22 Feb, 09:00 | Tue 23 Feb, 13:27:51 | Wed 24 Feb, 09:41:18, by an `accept` event | 80 of 80 USDC |

Round 3 has no `accept` event. The client did not answer before Saturday 08:10:09. The registry registers a `silence` record at that moment. `on_silence` is `accept`, and the charge is accepted when the record is registered.

After round 4 the total cap is reached. A fifth charge would be refused, also before the term ends.

The `open` event names its Monday in `scheduled_at`, for example `"2027-02-08T09:00:00Z"` in round 2. The registry does not register it before that moment. The Charge names the `open` event by `event_hash`, and it has no `scheduled_at`. If no charge for a Monday is registered before Wednesday 09:00, the registry registers a `late` record for that unit.

## 3. A disputed job

A client orders one audit of 10 pages at 15 USDC. The client does not accept the result and contests the charge. The arbiter named in the Terms decides how much the provider gets.

The part of the Terms that makes a dispute possible:

```json
{
  "dispute": {
    "arbiter": {
      "id": "arbiter.example",
      "method": "ed25519",
      "key": "HgdfkzvMgwQNcGCHxQhgvB93d2TCXj2LHse3K3qrvpb"
    },
    "response_period": { "unit": "day", "count": 2 },
    "decision_period": { "unit": "day", "count": 3 },
    "on_no_decision": "reject"
  }
}
```

Steps 1 to 7 are the same as for one job.

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant R as Registry
    participant P as Provider
    participant A as Arbiter
    Note over C,P: Outside OSA - the parties agree on the work, 15 USDC and 2 days
    R->>C: Terms v1 to sign, and the brief
    R->>P: Terms v1 to sign, and the brief
    C->>R: client signature
    P->>R: provider signature
    Note over R: registers the Terms, Mon 07:50:03
    P->>R: Event open
    Note over R: registers the Event, Mon 08:06:01<br/>outside OSA - locks 15 USDC in escrow
    P->>R: Charge of 15 USDC with delivery_hash
    Note over R: registers the Charge, Tue 13:40:05
    R->>C: Charge and the delivery for review
    rect rgba(128, 128, 128, 0.15)
        Note over C,A: Dispute
        C->>R: Event contest with body_hash - 4 of the 10 pages are missing
        Note over R: registers the Event, Wed 09:20:14<br/>the provider can answer before Fri 09:20:14<br/>outside OSA - the 15 USDC stay in escrow
        R->>P: the contest and the reasons
        P->>R: Event note with body_hash - those 4 pages returned errors
        Note over R: registers the Event, Thu 16:05:31
        R->>A: the records and the private content
        Note over A: checks the content against the hashes<br/>the arbiter can decide before Mon 09:20:14
        A->>R: Event decide, 9 of 15 USDC, with body_hash
        Note over R: registers the Event, Fri 11:30:47<br/>outside OSA - pays 9 USDC to the provider and 6 USDC back to the client
    end
```

| Step | Document | Signed by | Points to |
|---|---|---|---|
| 8 | Event `contest` | client | the Charge by `charge_hash`, the reasons by `body_hash` |
| 10 | Event `note` | provider | the `contest` by `event_hash`, the answer by `body_hash` |
| 12 | Event `decide` | arbiter | the `contest` by `event_hash`, the grounds by `body_hash` |

The charge stays the same signed document. The dispute changes how much is due for it: 9 USDC, not 15.

- If the provider does not answer before Friday 09:20:14, the arbiter decides from the documents that it has.
- If the arbiter does not decide before Monday 09:20:14, the registry registers its own Event `no_decision` at that moment. It points to the `contest` by `event_hash`, and `on_no_decision` applies. Here the charge is rejected.

## 4. Pay per request with a weekly statement

A client uses an agent that translates support messages, for two weeks, at 0.40 USDC a message. The provider sends one charge for each message. The client does not answer each charge. One time a week it accepts one statement.

The part of the Terms that makes this pay per request:

```json
{
  "rates": [
    {
      "service": "translation",
      "unit": "message",
      "fixed_price": "400000",
      "settle": {
        "mode": "statement",
        "statement_period": { "unit": "week", "count": 1 },
        "acceptance_period": { "unit": "day", "count": 2 },
        "on_silence": "accept"
      }
    }
  ],
  "limits": {
    "period_caps": [
      { "period": { "unit": "week", "count": 1 }, "amount": "30000000" }
    ]
  },
  "term": {
    "starts_at": "2027-03-01T00:00:00Z",
    "ends_at": "2027-03-15T00:00:00Z",
    "timezone": "UTC",
    "notice_period": { "unit": "day", "count": 1 },
    "dormancy_period": { "unit": "day", "count": 7 }
  }
}
```

The statement periods and the cap windows are the same two weeks: from Monday 1 March 00:00 and from Monday 8 March 00:00.

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant R as Registry
    participant P as Provider
    Note over C,P: Outside OSA - the parties agree on 0.40 USDC a message
    R->>C: Terms v1 to sign, and the brief
    R->>P: Terms v1 to sign, and the brief
    C->>R: client signature
    P->>R: provider signature
    Note over R: registers the Terms, Fri 26 Feb
    loop Each week, 2 times
        P->>R: Event open
        Note over R: registers the Event on Monday<br/>it applies to the statement period of this week<br/>outside OSA - locks 30 USDC, the cap of the week
        loop Each message
            C->>P: message to translate
            P->>C: translation
            P->>R: Charge of 0.40 USDC with event_hash of the open of this week, and delivery_hash
            Note over R: registers the Charge<br/>refuses it when the week would go over 30 USDC
        end
        Note over R: next Mon 00:00 - the statement period closes<br/>the registry computes the statement
        R->>C: statement of the week for review
        alt the client answers in time
            C->>R: Event accept for the whole statement
            Note over R: registers the Event
        else the client does not answer
            Note over R: registers its own Event silence<br/>on_silence is accept
        end
        Note over R: outside OSA - pays the provider and unlocks the rest of the 30 USDC
    end
    Note over C,P: Mon 15 Mar 00:00 - the term ends, the last statement is settled in the same way
```

| Week | Charges | Statement closes | Accepted | Due to the provider | Unlocked for the client |
|---|---|---|---|---|---|
| 1 | 56 × 0.40 = 22.40 USDC | Mon 8 Mar, 00:00 | Tue 9 Mar, 10:14:52, by an `accept` event | 22.40 USDC | 7.60 USDC |
| 2 | 71 × 0.40 = 28.40 USDC | Mon 15 Mar, 00:00 | Wed 17 Mar, 00:00:00, by a `silence` record of the registry | 28.40 USDC | 1.60 USDC |

In two weeks the provider sends 127 charges and is paid two times, 50.80 USDC in total.

- The translation itself goes between the client and the provider. The registry sees only the charge with the hash of the translation.
- A charge that would take the week over 30 USDC is not registered.
- One `open` event applies to one week. Each charge of that week names it. A charge that reaches the registry after the week has closed is refused, and the provider registers the `open` event of the new week first.
- The 30 USDC that the registry locks at the `open` event are the choice of this product. OSA counts only the cap.
- The last statement is accepted after the term has ended. The end of the term stops new charges. It does not stop the settlement of registered charges, and the registry registers the `silence` record of week 2 after the end.
- How the `accept` event and the `silence` record name the statement is open issue 5 in the [specification](../spec/osa-0.1.md#12-open-issues).
