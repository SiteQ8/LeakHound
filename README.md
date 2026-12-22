<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="about/logo-dark.svg">
    <img src="about/logo.svg" height="84" alt="LeakHound">
  </picture>
</p>
<!-- /logo -->

# LeakHound

LeakHound looks for secrets left behind in code, in configuration files and in the history of a git repository: API keys, cloud keys, private keys and passwords. It gives the file, the line and the column of each one, and hides most of the secret in its report. It is plain Python with no dependencies, so the same command runs on a laptop, before a commit and in CI.

[![Tests](https://github.com/SiteQ8/LeakHound/actions/workflows/ci.yml/badge.svg)](https://github.com/SiteQ8/LeakHound/actions/workflows/ci.yml)
![Python 3.9 or later](https://img.shields.io/badge/python-3.9%2B-7b2d14?style=flat-square)
[![MIT licence](https://img.shields.io/badge/licence-MIT-7b2d14?style=flat-square)](LICENSE)

This is its report on the sample file that comes with it. Every secret in the file is fake.

```text
$ leakhound scan examples/vulnerable_config.env

examples/vulnerable_config.env
  4:19  HIGH      AWS access key id  AKIA**************LE
  5:23  CRITICAL  AWS secret access key  wJal************************Qr
  6:14  HIGH      GitHub personal access token  ghp_************************yz
  7:16  HIGH      Google API key  AIza************************aH
  8:31  HIGH      Credentials in a url  S3cr********rd
  9:15  MEDIUM    Hardcoded secret  8f3b************************4c
  11:1  CRITICAL  Private key  ----************************--
  12:1  LOW       High entropy string  MIIB************************Qu

8 finding(s) across 1 file(s): 2 critical, 4 high, 1 medium, 1 low
```

## Install

With pipx:

```bash
pipx install git+https://github.com/SiteQ8/LeakHound.git
```

Or run it from a clone without installing anything:

```bash
git clone https://github.com/SiteQ8/LeakHound.git
cd LeakHound
python -m leakhound scan /path/to/your/project
```

## Use

```bash
leakhound scan .                                      # this folder and what is under it
leakhound scan config/production.env                  # one file
leakhound scan . --git-history                        # and every version of every file in the git history
leakhound scan . --exclude "tests/*" --exclude "*.min.js"
leakhound scan . --format json                        # or sarif, for code scanning on GitHub
leakhound rules                                       # the rules and their levels
```

It ends with 1 when it finds anything and 0 when it does not, so a script or a pipeline can stop on it. `--exit-zero` always ends with 0.

A secret that was committed and then deleted is still in the history, and `--git-history` finds it there. Revoke it: taking the line out is not enough.

## What it finds

Seventeen rules know the shape of a secret, and one more looks for text that is too random to be a word.

| Level | Rules |
|---|---|
| Critical | Private keys in PEM form, AWS secret access keys |
| High | AWS access key ids. GitHub tokens: classic, fine grained, OAuth, app and refresh. Keys of Google, Slack, Stripe, SendGrid and npm, and the `sk-` keys of language model services. A user name and password inside a URL |
| Medium | Slack webhooks, JSON web tokens, and a random looking value in quotes given to a name such as `password`, `secret`, `token` or `api_key` |
| Low | Any other string of 20 characters or more that looks random, which means an entropy of 4.3 bits or more per character |

It skips binary files, files over 5 MB, and folders such as `.git`, `node_modules`, `venv`, `build` and `dist`.

## Before every commit

Add this to `.pre-commit-config.yaml`. The long number is the commit to use, so change it when you want a newer version.

```yaml
repos:
  - repo: https://github.com/SiteQ8/LeakHound
    rev: a2cf043fc1de3fff0f62db27e686070337a31858
    hooks:
      - id: leakhound
```

## In CI

The build fails when there is a finding, and the findings show in the Security tab of the repository.

```yaml
name: secret scan
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  leakhound:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install git+https://github.com/SiteQ8/LeakHound.git
      - run: leakhound scan . --format sarif > leakhound.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: leakhound.sarif
```

## When a finding is not a secret

1. End the line with a comment that holds `leakhound:allow`.
2. List paths to skip in a `.leakhoundignore` file, one pattern to a line, in the folder you scan.
3. Raise the bar for random text with `--entropy-threshold`, or turn that check off with `--no-entropy`.

## Limits

- It reads one line at a time, so a secret that is split over lines or encoded is not seen.
- A password in a `.env` file, with no quotes around it, or in a JSON file, where the name has quotes of its own, is caught only when it is long and random.
- It does not check whether a key still works.
- The report shows the first four and the last two characters of a secret, which is most of a short password. Keep the report as private as the code.
- The patterns to skip work when it walks through a folder. A file named on the command line, which is how the commit hook calls it, is always read, and so is the history.
- A finding in the history names the file and the object in git, not the commit that brought it in.

LeakHound reads files and sends nothing to the network. Use it only on code you own or have written permission to test.

## Work on it

```bash
python -m unittest discover -s tests
```

[CONTRIBUTING.md](CONTRIBUTING.md) explains how to add a rule, [ROADMAP.md](ROADMAP.md) lists what is still missing, and [CHANGELOG.md](CHANGELOG.md) what has changed.

<!-- about -->
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

LeakHound is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). When a provider changes the shape of its keys the new shape goes into the rules, and the example of secrets in the applications chapter is brought up to date with it. It adds:

- A secret scan before each commit and in the pipeline, with a setup the reader can copy (chapter 9, Application Security and Open Banking)
- What leaked keys look like, and how their first letters say who issued them (chapter 9, Application Security and Open Banking)
- A secret taken out of the file that lives on in the history, as a case of deleting without destroying (chapter 9, Application Security and Open Banking)

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

أداة بلغة بايثون تبحث عن المفاتيح وكلمات المرور المنسية في الشيفرة وفي تاريخها على git، فتدل على الملف والسطر وتخفي أكثر السر في تقريرها.

أعدها [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

حين يغير أحد المزودين شكل مفاتيحه يضاف الشكل الجديد إلى قواعد الأداة، ثم يعدل عليه مثال الأسرار في فصل التطبيقات.

- فحص الأسرار قبل أن يدخل التعديل إلى المستودع ثم في خط التسليم، بإعداد جاهز ينسخه القارئ (الفصل 9، أمن التطبيقات والتطوير الآمن)
- شكل المفاتيح التي تتسرب من الشيفرة، وكيف تدل حروفها الأولى على من أصدرها (الفصل 9، أمن التطبيقات والتطوير الآمن)
- سر حذف من الملف وبقي في تاريخ المستودع، مثالا على أن الحذف ليس إتلافا (الفصل 11، أمن البيانات والخصوصية)

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE).
