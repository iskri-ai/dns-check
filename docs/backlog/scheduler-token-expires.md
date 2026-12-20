---
worth: yes
where: README.md:63
added: 2026-11-14
---
# the scheduler token expires on 2027-12-21

cron-job.org starts the dns-check workflow with two jobs, "dns-check checks" and "dns-check daily summary". Each job calls the workflow_dispatch API with a fine-grained token of the project's machine account, the account that GitHub Actions shows as starting these runs. When the token expires, every call fails, and both the checks and the daily summary stop.

## rotate around 2027-12-14

1. As the project's machine account, open https://github.com/settings/personal-access-tokens/new and create a fine-grained token with these settings.
   - token name `dns-check dispatch <expiry year>`
   - resource owner `iskri-ai`
   - expiration 366 days, the org maximum
   - repository access Only select repositories, `iskri-ai/dns-check`
   - repository permission `actions` with access read and write
2. An org owner opens https://github.com/organizations/iskri-ai/settings/personal-access-token-requests and approves the token.
3. On https://docs.github.com/en/rest/about-the-rest-api/api-versions check when support ends for the `X-GitHub-Api-Version` value in the jobs. If it ends before the new token expires, switch to the newest version, check its breaking changes for the dispatch call, and use it in step 4 and in the repo.
4. In cron-job.org, update and test the jobs one at a time, preferably away from scheduled calls, because a newer run cancels a waiting one. For each job, do the following.
   - Open it for editing. On the Advanced tab, set the `Authorization` header to `Bearer <new token>` and, if it changed, the API version. Save.
   - Click Test run. It must succeed.
   - Wait until its run on https://github.com/iskri-ai/dns-check/actions finishes. The run must pass and be started by the machine account.

   The test of the summary job also sends an extra daily summary to Telegram.
5. As the project's machine account, open https://github.com/settings/personal-access-tokens and delete the older `dns-check dispatch` token.
6. In this item, set the title to the new token's expiry date and the heading to a week before it. GitHub's expiry email goes to the machine account's mailbox, so set your own reminder for the new rotation date.
