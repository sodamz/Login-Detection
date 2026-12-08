# Source and license of train.csv

`train.csv` is derived from the **Login Data Set for Risk-Based Authentication**
by Stephan Wiefling, Paul René Jørgensen, Sigurd Thunem and Luigi Lo Iacono,
licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

- Data set: https://zenodo.org/record/6782156 (rba-dataset.zip, v1.0.0) and
  https://github.com/das-group/rba-dataset
- Publication, which the data set's license asks users to cite:
  Stephan Wiefling, Paul René Jørgensen, Sigurd Thunem and Luigi Lo Iacono:
  "Pump Up Password Security! Evaluating and Enhancing Risk-Based Authentication
  on a Real-World Large-Scale Online Service". ACM Transactions on Privacy and
  Security (2022). doi: [10.1145/3546069](https://doi.org/10.1145/3546069)

The authors synthesised the data set's values from the real logins of a
Norwegian online service; they describe them as plausible but artificial.

## Changes made

`train.csv` contains no rows, IP addresses, user agents or identifiers of the
original data set. It was produced by `MlRbaEvaluation`, which replays the data
set in time order and computes, for each successful login with confirmed
history, the 11 features of `RbaLoginRiskModel` from the account's earlier
attempts. The file keeps all 86 logins labelled as account takeover that had
history (label 1) and 20,000 other normal logins drawn with a fixed seed
(label 0), with values rounded to 6 significant digits.

This derived file is shared under the same CC BY 4.0 license. The original
authors do not endorse this project.
